package mount

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/seaweedfs/go-fuse/v2/fuse"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type csiSSETestFiler struct {
	filer_pb.UnimplementedSeaweedFilerServer
	mu             sync.Mutex
	entries        map[util.FullPath]*filer_pb.Entry
	beforeRollback func(*filer_pb.Entry)
	deletes        int
	logTs          int64
}

func newCSISSETestFiler() *csiSSETestFiler {
	return &csiSSETestFiler{
		entries: map[util.FullPath]*filer_pb.Entry{},
		logTs:   100,
	}
}

func (f *csiSSETestFiler) nextTsLocked() int64 {
	f.logTs++
	return f.logTs
}

func (f *csiSSETestFiler) CreateEntry(_ context.Context, r *filer_pb.CreateEntryRequest) (*filer_pb.CreateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := util.NewFullPath(r.Directory, r.Entry.Name)
	stored := f.entries[p]
	if stored != nil && r.OExcl {
		return &filer_pb.CreateEntryResponse{Error: "entry already exists", ErrorCode: filer_pb.FilerError_ENTRY_ALREADY_EXISTS}, nil
	}
	for _, c := range r.GetCondition().GetClauses() {
		if c.Kind == filer_pb.WriteCondition_IF_NOT_EXISTS && stored != nil ||
			c.Kind == filer_pb.WriteCondition_IF_ENTRY_EQUAL && !proto.Equal(c.ExpectedEntry, stored) {
			return &filer_pb.CreateEntryResponse{Error: "precondition failed", ErrorCode: filer_pb.FilerError_PRECONDITION_FAILED}, nil
		}
	}
	ts := f.nextTsLocked()
	r.Entry.CommitTsNs = ts
	f.entries[p] = proto.Clone(r.Entry).(*filer_pb.Entry)
	return &filer_pb.CreateEntryResponse{
		LogTsNs: ts,
		MetadataEvent: &filer_pb.SubscribeMetadataResponse{
			Directory: r.Directory,
			TsNs:      ts,
			EventNotification: &filer_pb.EventNotification{
				NewEntry:      proto.Clone(r.Entry).(*filer_pb.Entry),
				NewParentPath: r.Directory,
			},
		},
	}, nil
}

func (f *csiSSETestFiler) UpdateEntry(_ context.Context, r *filer_pb.UpdateEntryRequest) (*filer_pb.UpdateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := util.NewFullPath(r.Directory, r.Entry.Name)
	ts := f.nextTsLocked()
	f.entries[p] = proto.Clone(r.Entry).(*filer_pb.Entry)
	return &filer_pb.UpdateEntryResponse{
		LogTsNs: ts,
		MetadataEvent: &filer_pb.SubscribeMetadataResponse{
			Directory: r.Directory,
			TsNs:      ts,
			EventNotification: &filer_pb.EventNotification{
				OldEntry:      &filer_pb.Entry{Name: r.Entry.Name},
				NewEntry:      proto.Clone(r.Entry).(*filer_pb.Entry),
				NewParentPath: r.Directory,
			},
		},
	}, nil
}

func (f *csiSSETestFiler) LookupDirectoryEntry(_ context.Context, r *filer_pb.LookupDirectoryEntryRequest) (*filer_pb.LookupDirectoryEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stored := f.entries[util.NewFullPath(r.Directory, r.Name)]
	if stored == nil {
		return nil, status.Error(codes.NotFound, filer_pb.ErrNotFound.Error())
	}
	return &filer_pb.LookupDirectoryEntryResponse{
		Entry:   proto.Clone(stored).(*filer_pb.Entry),
		LogTsNs: f.logTs,
	}, nil
}

func (f *csiSSETestFiler) DeleteEntry(_ context.Context, r *filer_pb.DeleteEntryRequest) (*filer_pb.DeleteEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	p := util.NewFullPath(r.Directory, r.Name)
	delete(f.entries, p)
	ts := f.nextTsLocked()
	return &filer_pb.DeleteEntryResponse{
		MetadataEvent: &filer_pb.SubscribeMetadataResponse{
			Directory: r.Directory,
			TsNs:      ts,
			EventNotification: &filer_pb.EventNotification{
				OldEntry: &filer_pb.Entry{Name: r.Name},
			},
		},
	}, nil
}

func (f *csiSSETestFiler) ObjectTransaction(_ context.Context, r *filer_pb.ObjectTransactionRequest) (*filer_pb.ObjectTransactionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(r.Mutations) != 1 || len(r.GetCondition().GetClauses()) != 1 {
		return nil, status.Error(codes.InvalidArgument, "expected a guarded delete")
	}
	m, c := r.Mutations[0], r.Condition.Clauses[0]
	p := util.NewFullPath(m.Directory, m.Name)
	if m.Type != filer_pb.ObjectMutation_DELETE || r.LockKey != string(p) ||
		r.RouteKey != s3_constants.ObjectWriteRouteKeyPrefix+string(p) || c.Kind != filer_pb.WriteCondition_IF_ENTRY_EQUAL {
		return nil, status.Error(codes.InvalidArgument, "incorrect delete guard or lock")
	}
	if f.beforeRollback != nil {
		f.beforeRollback(f.entries[p])
	}
	if !proto.Equal(f.entries[p], c.ExpectedEntry) {
		return &filer_pb.ObjectTransactionResponse{ErrorCode: filer_pb.FilerError_PRECONDITION_FAILED}, nil
	}
	delete(f.entries, p)
	f.deletes++
	return &filer_pb.ObjectTransactionResponse{LogTsNs: f.nextTsLocked()}, nil
}

func (f *csiSSETestFiler) stored(p util.FullPath) *filer_pb.Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.entries[p]; e != nil {
		return proto.Clone(e).(*filer_pb.Entry)
	}
	return nil
}

func (f *csiSSETestFiler) put(p util.FullPath, e *filer_pb.Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextTsLocked()
	f.entries[p] = proto.Clone(e).(*filer_pb.Entry)
}

type encryptedFakeObject struct {
	ciphertext []byte
	iv         []byte
	etag       string
}

type fakeSSES3Gateway struct {
	server    *httptest.Server
	key       []byte
	mu        sync.Mutex
	objects   map[string]encryptedFakeObject
	failPUT   int
	block     chan struct{}
	blockKey  string
	blockHit  chan struct{}
	calls     atomic.Int32
	getCalls  atomic.Int32
	postCalls atomic.Int32
}

func (g *fakeSSES3Gateway) cryptCTR(iv, src []byte) []byte {
	block, err := aes.NewCipher(g.key)
	if err != nil {
		panic(err)
	}
	dst := make([]byte, len(src))
	cipher.NewCTR(block, iv).XORKeyStream(dst, src)
	return dst
}

func (g *fakeSSES3Gateway) decrypted(key string) ([]byte, bool) {
	g.mu.Lock()
	obj, ok := g.objects[key]
	g.mu.Unlock()
	if !ok {
		return nil, false
	}
	return g.cryptCTR(obj.iv, obj.ciphertext), true
}

func (g *fakeSSES3Gateway) ciphertext(key string) []byte {
	g.mu.Lock()
	obj := g.objects[key]
	g.mu.Unlock()
	return bytes.Clone(obj.ciphertext)
}

func newFakeSSES3Gateway(t *testing.T, fakeFiler *csiSSETestFiler, bucketsPath string) *fakeSSES3Gateway {
	t.Helper()
	aesKey := make([]byte, 32)
	for i := range aesKey {
		aesKey[i] = byte(i + 1)
	}
	g := &fakeSSES3Gateway{
		key:     aesKey,
		objects: map[string]encryptedFakeObject{},
	}
	g.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.calls.Add(1)
		key := r.URL.Path // "/bucket/prefix/name"
		if g.block != nil && (g.blockKey == "" || g.blockKey == key) {
			if g.blockHit != nil {
				select {
				case g.blockHit <- struct{}{}:
				default:
				}
			}
			select {
			case <-g.block:
			case <-r.Context().Done():
				return
			}
		}
		filerPath := util.FullPath(bucketsPath + key)
		switch r.Method {
		case http.MethodGet:
			g.getCalls.Add(1)
			g.mu.Lock()
			obj, ok := g.objects[key]
			g.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if im := r.Header.Get("If-Match"); im != "" && im != obj.etag {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			plain := g.cryptCTR(obj.iv, obj.ciphertext)
			w.Header().Set("ETag", obj.etag)
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			if rg := r.Header.Get("Range"); rg != "" {
				var start, end int
				if _, err := fmt.Sscanf(rg, "bytes=%d-%d", &start, &end); err == nil {
					if start < 0 || start >= len(plain) {
						w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
						return
					}
					if end >= len(plain) {
						end = len(plain) - 1
					}
					slice := plain[start : end+1]
					w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(plain)))
					w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(slice)
					return
				}
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(plain)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(plain)
		case http.MethodPost:
			g.postCalls.Add(1)
			g.mu.Lock()
			failStatus := g.failPUT
			g.mu.Unlock()
			if failStatus != 0 {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(failStatus)
				if failStatus == http.StatusForbidden {
					_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>denied</Message></Error>`))
				}
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			sum := md5.Sum(body)
			hexMD5 := hex.EncodeToString(sum[:])
			quotedETag := `"` + hexMD5 + `"`

			base := fakeFiler.stored(filerPath)
			if base == nil {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			next := proto.Clone(base).(*filer_pb.Entry)
			if next.Attributes == nil {
				next.Attributes = &filer_pb.FuseAttributes{}
			}
			next.Content = nil
			next.Chunks = nil
			if len(body) > 0 {
				next.Chunks = []*filer_pb.FileChunk{{
					FileId:  "1,01",
					Offset:  0,
					Size:    uint64(len(body)),
					SseType: filer_pb.SSEType_SSE_S3,
				}}
			}
			next.Attributes.FileSize = uint64(len(body))
			next.Attributes.Md5 = sum[:]
			next.Attributes.FileMode &^= 0o6000
			next.Attributes.Mtime = time.Now().Unix()
			next.Attributes.Ctime = next.Attributes.Mtime
			if next.Extended == nil {
				next.Extended = map[string][]byte{}
			}
			next.Extended[s3_constants.ExtETagKey] = []byte(hexMD5)
			next.Extended[s3_constants.AmzServerSideEncryption] = []byte(s3_constants.SSEAlgorithmAES256)
			fakeFiler.put(filerPath, next)

			iv := make([]byte, aes.BlockSize)
			if _, err := rand.Read(iv); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			encrypted := g.cryptCTR(iv, body)

			g.mu.Lock()
			g.objects[key] = encryptedFakeObject{ciphertext: encrypted, iv: iv, etag: quotedETag}
			g.mu.Unlock()

			w.Header().Set("ETag", quotedETag)
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(g.server.Close)
	return g
}

func newCSISSES3TestMount(t *testing.T) (*WFS, *csiSSETestFiler, *fakeSSES3Gateway) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "writer")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("AWS_REGION", "us-east-1")

	wfs, _ := newCreateTestWFS(t)
	const mountRoot = "/buckets/b/pvc1"
	wfs.option.FilerMountRootPath = mountRoot
	wfs.option.Collection = "tenant-pvc1"
	wfs.option.SSES3CSIWrite = true
	wfs.option.EagerFilerCreate = true
	wfs.option.DefaultPermissions = true
	wfs.inodeToPath = NewInodeToPath(util.FullPath(mountRoot), 0)
	wfs.inodeToPath.MarkChildrenCached(util.FullPath(mountRoot))

	fakeFiler := newCSISSETestFiler()
	startFakeFiler(t, wfs, fakeFiler)

	gw := newFakeSSES3Gateway(t, fakeFiler, "/buckets")
	reader, err := NewSSES3ReaderForMount(context.Background(), "/buckets", mountRoot, gw.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	reader.cfg.HTTPClient = gw.server.Client()
	wfs.option.SSES3Reader = reader

	return wfs, fakeFiler, gw
}

func TestCSISSES3WriteUpdatesMetaCache(t *testing.T) {
	wfs, _, _ := newCSISSES3TestMount(t)

	var createOut fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_RDWR), "hello.txt", &createOut); code != fuse.OK {
		t.Fatalf("Create = %v, want OK", code)
	}
	payload := []byte("hello encrypted world")
	n, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   0,
		Size:     uint32(len(payload)),
	}, payload)
	if code != fuse.OK || int(n) != len(payload) {
		t.Fatalf("Write = (%d, %v), want (%d, OK)", n, code, len(payload))
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})

	// Immediately after Release, metaCache must already hold the written size
	// and SSE-S3 ETag without waiting for an async filer subscription event.
	entry, _, err := wfs.metaCache.FindEntry(context.Background(), util.FullPath("/buckets/b/pvc1/hello.txt"))
	if err != nil || entry == nil {
		t.Fatalf("metaCache.FindEntry = (%v, %v)", entry, err)
	}
	if entry.FileSize != uint64(len(payload)) {
		t.Fatalf("metaCache FileSize = %d, want %d", entry.FileSize, len(payload))
	}
	sum := md5.Sum(payload)
	wantETag := hex.EncodeToString(sum[:])
	if got := string(entry.Extended[s3_constants.ExtETagKey]); got != wantETag {
		t.Fatalf("metaCache ETag = %q, want %q", got, wantETag)
	}
}

func TestCSISSES3CreateRollbackOnGatewayFailure(t *testing.T) {
	wfs, fakeFiler, gw := newCSISSES3TestMount(t)
	gw.mu.Lock()
	gw.failPUT = http.StatusForbidden
	gw.mu.Unlock()

	var createOut fuse.CreateOut
	code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY), "ghost.txt", &createOut)
	if code != fuse.EACCES {
		t.Fatalf("Create = %v, want EACCES", code)
	}
	if stored := fakeFiler.stored(util.FullPath("/buckets/b/pvc1/ghost.txt")); stored != nil {
		t.Fatalf("unencrypted placeholder leaked on filer after failed Create: %+v", stored)
	}
	if cached, _, err := wfs.metaCache.FindEntry(context.Background(), util.FullPath("/buckets/b/pvc1/ghost.txt")); err == nil && cached != nil {
		t.Fatalf("placeholder leaked in metaCache after failed Create: %+v", cached)
	}

	// Once gateway access is restored, O_CREAT|O_EXCL must succeed instead of EEXIST.
	gw.mu.Lock()
	gw.failPUT = 0
	gw.mu.Unlock()
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY), "ghost.txt", &createOut); code != fuse.OK {
		t.Fatalf("retry Create O_EXCL = %v, want OK", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})
}

func TestCSISSES3FailedCreatePreservesReplacement(t *testing.T) {
	wfs, filer, gateway := newCSISSES3TestMount(t)
	gateway.failPUT = http.StatusForbidden
	// A second create at the same name can have identical Unix metadata.
	filer.beforeRollback = func(current *filer_pb.Entry) { current.CommitTsNs++ }
	var out fuse.CreateOut
	code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY), "peer", &out)
	if code != fuse.EACCES || filer.stored("/buckets/b/pvc1/peer") == nil || filer.deletes != 0 {
		t.Fatalf("failed Create = %v, deletes = %d; replacement must survive", code, filer.deletes)
	}
}

func TestCSISSES3WriteHonorsOAppend(t *testing.T) {
	wfs, _, gw := newCSISSES3TestMount(t)

	var createOut fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND), "log.txt", &createOut); code != fuse.OK {
		t.Fatalf("Create = %v", code)
	}
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   0,
		Flags:    syscall.O_APPEND,
	}, []byte("first\n")); code != fuse.OK {
		t.Fatalf("first Write = %v", code)
	}
	// Simulate a stale kernel offset (0) with O_APPEND set; it must append at
	// the authoritative filer size rather than overwriting "first\n".
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   0,
		Flags:    syscall.O_APPEND,
	}, []byte("second\n")); code != fuse.OK {
		t.Fatalf("second O_APPEND Write = %v", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})

	raw, ok := gw.decrypted("/b/pvc1/log.txt")
	if !ok || string(raw) != "first\nsecond\n" {
		t.Fatalf("appended content = %q (ok=%v), want %q", string(raw), ok, "first\nsecond\n")
	}
}

func TestCSISSES3OpenRejectsSSEKMSAndSSECBeforeTruncate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sseType filer_pb.SSEType
		ext     map[string][]byte
	}{
		{"SSE-KMS", filer_pb.SSEType_SSE_KMS, map[string][]byte{s3_constants.AmzServerSideEncryption: []byte(s3_constants.SSEAlgorithmKMS)}},
		{"SSE-C", filer_pb.SSEType_SSE_C, map[string][]byte{s3_constants.AmzServerSideEncryptionCustomerAlgorithm: []byte(s3_constants.SSEAlgorithmAES256)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wfs, fakeFiler, gw := newCSISSES3TestMount(t)
			p := util.FullPath("/buckets/b/pvc1/secret.bin")
			entry := &filer_pb.Entry{
				Name: "secret.bin",
				Attributes: &filer_pb.FuseAttributes{
					FileMode: uint32(syscall.S_IFREG | 0o644),
					FileSize: 10,
					Inode:    901,
					Crtime:   10,
					Mtime:    10,
					Uid:      123,
					Gid:      456,
				},
				Chunks:   []*filer_pb.FileChunk{{FileId: "2,01", Offset: 0, Size: 10, SseType: tc.sseType}},
				Extended: tc.ext,
			}
			fakeFiler.put(p, entry)
			inode := wfs.inodeToPath.Lookup(p, entry.Attributes.Crtime, false, false, entry.Attributes.Inode, true)

			var openOut fuse.OpenOut
			status := wfs.Open(nil, &fuse.OpenIn{
				InHeader: fuse.InHeader{NodeId: inode, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
				Flags:    syscall.O_WRONLY | syscall.O_TRUNC,
			}, &openOut)
			if status != fuse.ENOTSUP {
				t.Fatalf("Open(O_WRONLY|O_TRUNC) on %s = %v, want ENOTSUP", tc.name, status)
			}
			if gw.calls.Load() != 0 {
				t.Fatalf("gateway was called %d times for %s object", gw.calls.Load(), tc.name)
			}

			var createOut fuse.CreateOut
			status = wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_WRONLY|syscall.O_TRUNC), "secret.bin", &createOut)
			if status != fuse.ENOTSUP {
				t.Fatalf("Create(O_WRONLY|O_TRUNC) on %s = %v, want ENOTSUP", tc.name, status)
			}
			if gw.calls.Load() != 0 {
				t.Fatalf("gateway was called %d times for %s object on Create", gw.calls.Load(), tc.name)
			}
		})
	}
}

func TestCSISSES3SetAttrTruncateModeMtimeAndCancel(t *testing.T) {
	wfs, fakeFiler, gw := newCSISSES3TestMount(t)

	var createOut fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_RDWR), "attr.txt", &createOut); code != fuse.OK {
		t.Fatalf("Create = %v", code)
	}
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
	}, []byte("0123456789")); code != fuse.OK {
		t.Fatalf("Write = %v", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})

	// Simulate kernel sending FATTR_SIZE | FATTR_MODE (e.g. killpriv clearing SUID/SGID)
	// alongside FATTR_MTIME.
	wantMtime := uint64(1700000123)
	var attrOut fuse.AttrOut
	code := wfs.SetAttr(nil, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{
			InHeader: fuse.InHeader{NodeId: createOut.NodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
			Valid:    fuse.FATTR_SIZE | fuse.FATTR_MODE | fuse.FATTR_MTIME,
			Size:     4,
			Mode:     0o640,
			Mtime:    wantMtime,
		},
	}, &attrOut)
	if code != fuse.OK {
		t.Fatalf("SetAttr(SIZE|MODE|MTIME) = %v, want OK", code)
	}
	if attrOut.Size != 4 || attrOut.Mode&0o7777 != 0o640 || attrOut.Mtime != wantMtime {
		t.Fatalf("SetAttr out = size:%d mode:%o mtime:%d", attrOut.Size, attrOut.Mode&0o7777, attrOut.Mtime)
	}
	if stored := fakeFiler.stored(util.FullPath("/buckets/b/pvc1/attr.txt")); stored.GetAttributes().GetFileSize() != 4 ||
		stored.GetAttributes().GetFileMode()&0o7777 != 0o640 || stored.GetAttributes().GetMtime() != int64(wantMtime) {
		t.Fatalf("stored entry after SetAttr = %+v", stored.GetAttributes())
	}

	// Verify FUSE cancel channel interrupts resizeCSIEncryptedFile immediately.
	gw.block = make(chan struct{})
	defer close(gw.block)
	cancel := make(chan struct{})
	close(cancel)
	code = wfs.SetAttr(cancel, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{
			InHeader: fuse.InHeader{NodeId: createOut.NodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
			Valid:    fuse.FATTR_SIZE,
			Size:     2,
		},
	}, &attrOut)
	if code != fuse.EINTR {
		t.Fatalf("cancelled SetAttr = %v, want EINTR", code)
	}
}

func TestCSISSES3SingleUploadLimit(t *testing.T) {
	wfs, _, _ := newCSISSES3TestMount(t)
	var out fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_WRONLY), "large", &out); code != fuse.OK {
		t.Fatal(code)
	}
	fh := wfs.GetHandle(FileHandleId(out.Fh))
	defer wfs.ReleaseHandle(FileHandleId(out.Fh))
	if code := wfs.stageCSIEncryptedWrite(t.Context(), fh, maxCSIEncryptedFileBytes, []byte{0}, false); code != fuse.Status(syscall.EFBIG) {
		t.Fatalf("write past single-upload limit: %v", code)
	}
	if code := wfs.resizeCSIEncryptedFile(t.Context(), fh, maxCSIEncryptedFileBytes+1); code != fuse.Status(syscall.EFBIG) {
		t.Fatalf("truncate past single-upload limit: %v", code)
	}
	if fh.hasDirtySSEStage() {
		t.Fatal("rejected writes left a dirty stage")
	}
}

func TestCSISSES3QuotaPublishedDuringRefresh(t *testing.T) {
	f := &statsFiler{total: 1 << 30, release: make(chan struct{})}
	wfs := newPagingWFS(t, util.FullPath("/"), nil, 0)
	startFakeFiler(t, wfs, f)
	wfs.option.Quota = 4 << 20
	wfs.option.SSES3CSIWrite = true
	wfs.ResetUncommittedBytes()
	t.Cleanup(wfs.ResetUncommittedBytes)
	if !wfs.reserveSSEQuota(3 << 20) {
		t.Fatal("initial reservation failed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		wfs.checkQuotaOnce()
	}()
	waitUntil(t, "statistics snapshot", func() bool { return f.calls.Load() > 0 })
	wfs.settleSSEQuota(3<<20, 3<<20)
	close(f.release)
	<-done
	if wfs.reserveSSEQuota(2<<20) || !wfs.reserveSSEQuota(1<<20) {
		t.Fatal("late statistics must leave exactly 1 MiB available")
	}
	wfs.settleSSEQuota(1<<20, 0)
	// The next snapshot can retire the earlier charge (e.g. after deletion).
	wfs.checkQuotaOnce()
	if !wfs.reserveSSEQuota(4 << 20) {
		t.Fatal("next refresh did not retire the previous charge")
	}
}

// A statfs response may arrive after a newer quota snapshot has already
// retired local charges. It must not restore the older usage.
func TestCSISSES3QuotaIgnoresEarlierStatfs(t *testing.T) {
	wfs := newPagingWFS(t, util.FullPath("/"), nil, 0)
	startFakeFiler(t, wfs, &statsFiler{total: 1 << 30})
	wfs.option.Quota = 4 << 20
	wfs.option.SSES3CSIWrite = true
	wfs.stats.quotaRefresh = 1
	wfs.stats.UsedSize = 3 << 20
	wfs.fetchStats(make(chan struct{}), 0)
	if wfs.reserveSSEQuota(2 << 20) {
		t.Fatal("statfs overwrote a more recent quota snapshot")
	}
}

func TestCSISSES3RejectedResizePreservesWrites(t *testing.T) {
	for _, tc := range []struct {
		name       string
		persist    bool
		size       uint64
		httpStatus int
		want       fuse.Status
	}{
		{"committed shrink", true, 0, http.StatusServiceUnavailable, fuse.EIO},
		{"dirty shrink", false, 17, http.StatusServiceUnavailable, fuse.EIO},
		{"dirty denied", false, 0, http.StatusForbidden, fuse.EACCES},
		{"dirty extend", false, 4096, http.StatusForbidden, fuse.EACCES},
		{"committed extend", true, 4096, http.StatusServiceUnavailable, fuse.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wfs, _, gw := newCSISSES3TestMount(t)
			wfs.option.Quota = 4096
			wfs.ResetUncommittedBytes()
			t.Cleanup(wfs.ResetUncommittedBytes)
			var out fuse.CreateOut
			if status := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_RDWR), "resize", &out); status != fuse.OK {
				t.Fatal(status)
			}
			header := fuse.InHeader{NodeId: out.NodeId}
			data := bytes.Repeat([]byte{0x5a}, 1024)
			if _, status := wfs.Write(nil, &fuse.WriteIn{InHeader: header, Fh: out.Fh, Size: uint32(len(data))}, data); status != fuse.OK {
				t.Fatal(status)
			}
			syncFile := func() {
				t.Helper()
				if status := wfs.Fsync(nil, &fuse.FsyncIn{InHeader: header, Fh: out.Fh}); status != fuse.OK {
					t.Fatal(status)
				}
			}
			if tc.persist {
				syncFile()
			}
			gw.mu.Lock()
			gw.failPUT = tc.httpStatus
			gw.mu.Unlock()
			var req fuse.SetAttrIn
			req.NodeId, req.Valid, req.Size = out.NodeId, fuse.FATTR_SIZE, tc.size
			status := wfs.SetAttr(nil, &req, &fuse.AttrOut{})
			gw.mu.Lock()
			gw.failPUT = 0
			gw.mu.Unlock()
			if status != tc.want {
				t.Fatalf("resize = %v, want %v", status, tc.want)
			}
			if wfs.isOverQuotaAfter(3072) || !wfs.isOverQuotaAfter(3073) {
				t.Error("rejected resize changed reserved quota")
			}
			syncFile()
			wfs.Release(nil, &fuse.ReleaseIn{InHeader: header, Fh: out.Fh})
			if got, ok := gw.decrypted("/b/pvc1/resize"); !ok || !bytes.Equal(got, data) {
				t.Errorf("fsync after rejected resize stored %d bytes, want original %d", len(got), len(data))
			}
		})
	}
}

func TestCSISSES3DirtyQuotaSurvivesRefresh(t *testing.T) {
	wfs, _, _ := newCSISSES3TestMount(t)
	wfs.option.Quota = 1024
	wfs.ResetUncommittedBytes()
	t.Cleanup(wfs.ResetUncommittedBytes)
	start := make(chan struct{})
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			results <- wfs.reserveSSEQuota(600)
		}()
	}
	close(start)
	if a, b := <-results, <-results; a == b {
		t.Fatal("exactly one reservation should fit")
	}
	wfs.ResetUncommittedBytes()
	if wfs.reserveSSEQuota(425) {
		t.Fatal("Filer statistics refresh released dirty bytes")
	}
	wfs.settleSSEQuota(600, 100)
	if !wfs.reserveSSEQuota(924) || wfs.reserveSSEQuota(1) {
		t.Fatal("published and still-dirty growth must both count")
	}
	wfs.settleSSEQuota(924, 0)
}

func TestCSISSES3Write4xxDoesNotChargeQuota(t *testing.T) {
	wfs, _, gw := newCSISSES3TestMount(t)
	wfs.option.Quota = 1024
	wfs.ResetUncommittedBytes()
	t.Cleanup(wfs.ResetUncommittedBytes)

	var createOut fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_WRONLY), "quota.txt", &createOut); code != fuse.OK {
		t.Fatalf("Create = %v", code)
	}
	gw.mu.Lock()
	gw.failPUT = http.StatusForbidden
	gw.mu.Unlock()

	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
	}, make([]byte, 256)); code != fuse.OK {
		t.Fatalf("staged Write = %v, want OK", code)
	}
	if code := wfs.Flush(nil, &fuse.FlushIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
	}); code != fuse.EACCES {
		t.Fatalf("denied Flush = %v, want EACCES", code)
	}
	if wfs.isOverQuotaAfter(1024) {
		t.Fatal("403 flush left a quota charge")
	}
	if fh, ok := wfs.fhMap.FindFileHandle(createOut.NodeId); !ok || fh.sseStage != nil {
		t.Fatal("rejected stage was retained")
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})
}

func TestCSISSES3FuseUploadDownloadRoundTrip(t *testing.T) {
	wfs, _, gw := newCSISSES3TestMount(t)

	readAllViaFUSE := func(nodeId uint64, chunkSize int) []byte {
		t.Helper()
		var openOut fuse.OpenOut
		if status := wfs.Open(nil, &fuse.OpenIn{
			InHeader: fuse.InHeader{NodeId: nodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
			Flags:    syscall.O_RDONLY,
		}, &openOut); status != fuse.OK {
			t.Fatalf("Open(O_RDONLY) = %v, want OK", status)
		}
		defer wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: nodeId}, Fh: openOut.Fh})
		if openOut.OpenFlags&fuse.FOPEN_DIRECT_IO == 0 {
			t.Fatalf("Open(O_RDONLY) OpenFlags = %#x, want FOPEN_DIRECT_IO set", openOut.OpenFlags)
		}
		var out []byte
		buf := make([]byte, chunkSize)
		for offset := uint64(0); ; {
			res, status := wfs.Read(nil, &fuse.ReadIn{
				InHeader: fuse.InHeader{NodeId: nodeId},
				Fh:       openOut.Fh,
				Offset:   offset,
				Size:     uint32(len(buf)),
			}, buf)
			if status != fuse.OK {
				t.Fatalf("Read(offset=%d) = %v, want OK", offset, status)
			}
			got, status := res.Bytes(buf)
			if status != fuse.OK {
				t.Fatalf("ReadResult.Bytes(offset=%d) = %v", offset, status)
			}
			if len(got) == 0 {
				break
			}
			out = append(out, got...)
			offset += uint64(len(got))
		}
		return out
	}

	readRangeViaFUSE := func(nodeId uint64, offset uint64, length int) []byte {
		t.Helper()
		var openOut fuse.OpenOut
		if status := wfs.Open(nil, &fuse.OpenIn{
			InHeader: fuse.InHeader{NodeId: nodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
			Flags:    syscall.O_RDONLY,
		}, &openOut); status != fuse.OK {
			t.Fatalf("Open(O_RDONLY) = %v", status)
		}
		defer wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: nodeId}, Fh: openOut.Fh})
		buf := make([]byte, length)
		res, status := wfs.Read(nil, &fuse.ReadIn{
			InHeader: fuse.InHeader{NodeId: nodeId},
			Fh:       openOut.Fh,
			Offset:   offset,
			Size:     uint32(length),
		}, buf)
		if status != fuse.OK {
			t.Fatalf("Read(offset=%d, len=%d) = %v", offset, length, status)
		}
		got, status := res.Bytes(buf)
		if status != fuse.OK {
			t.Fatalf("ReadResult.Bytes = %v", status)
		}
		return bytes.Clone(got)
	}

	// 1. Create and write initial payload, then partial overwrite, append, and sparse write.
	var createOut fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_RDWR), "roundtrip.bin", &createOut); code != fuse.OK {
		t.Fatalf("Create = %v", code)
	}
	initial := make([]byte, 8192)
	if _, err := rand.Read(initial); err != nil {
		t.Fatal(err)
	}
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   0,
	}, initial); code != fuse.OK {
		t.Fatalf("initial Write = %v", code)
	}
	patch := []byte("PATCHED-MIDDLE-SECTION")
	const patchOffset = 1000
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   patchOffset,
	}, patch); code != fuse.OK {
		t.Fatalf("patch Write = %v", code)
	}
	appended := []byte("--APPENDED-TAIL--")
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   0,
		Flags:    syscall.O_APPEND,
	}, appended); code != fuse.OK {
		t.Fatalf("append Write = %v", code)
	}
	sparse := []byte("AFTER-HOLE")
	sparseOffset := uint64(len(initial) + len(appended) + 512)
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   sparseOffset,
	}, sparse); code != fuse.OK {
		t.Fatalf("sparse Write = %v", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})

	expected := make([]byte, int(sparseOffset)+len(sparse))
	copy(expected, initial)
	copy(expected[patchOffset:], patch)
	copy(expected[len(initial):], appended)
	copy(expected[sparseOffset:], sparse)

	// Confirm the gateway stores AES-256-CTR ciphertext, not plaintext.
	cipherBytes := gw.ciphertext("/b/pvc1/roundtrip.bin")
	if len(cipherBytes) != len(expected) || bytes.Equal(cipherBytes, expected) {
		t.Fatalf("gateway did not store encrypted ciphertext (len=%d, want=%d)", len(cipherBytes), len(expected))
	}

	// Read back full file in 1 KiB FUSE range reads and verify exact bytes.
	if got := readAllViaFUSE(createOut.NodeId, 1024); !bytes.Equal(got, expected) {
		t.Fatalf("full FUSE read mismatch: got %d bytes, want %d", len(got), len(expected))
	}
	// Verify partial range reads across patch, zero hole, tail, and past EOF.
	for _, r := range [][2]int{
		{patchOffset - 16, 64},
		{len(initial) - 10, 600},
		{int(sparseOffset) - 32, 128},
	} {
		end := r[0] + r[1]
		if end > len(expected) {
			end = len(expected)
		}
		want := expected[r[0]:end]
		if got := readRangeViaFUSE(createOut.NodeId, uint64(r[0]), r[1]); !bytes.Equal(got, want) {
			t.Fatalf("FUSE range read [%d,+%d) mismatch: got %d bytes, want %d", r[0], r[1], len(got), len(want))
		}
	}
	if got := readRangeViaFUSE(createOut.NodeId, uint64(len(expected)+10), 64); len(got) != 0 {
		t.Fatalf("past-EOF read returned %d bytes, want 0", len(got))
	}

	// 2. Grow via SetAttr and verify zero-padded tail on FUSE read.
	grownSize := uint64(len(expected) + 256)
	var attrOut fuse.AttrOut
	if code := wfs.SetAttr(nil, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{
			InHeader: fuse.InHeader{NodeId: createOut.NodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
			Valid:    fuse.FATTR_SIZE,
			Size:     grownSize,
		},
	}, &attrOut); code != fuse.OK {
		t.Fatalf("SetAttr grow = %v", code)
	}
	grownExpected := make([]byte, int(grownSize))
	copy(grownExpected, expected)
	if got := readAllViaFUSE(createOut.NodeId, 2048); !bytes.Equal(got, grownExpected) {
		t.Fatalf("read after grow mismatch: got %d bytes, want %d", len(got), len(grownExpected))
	}

	// 3. Shrink via SetAttr and verify truncated content on FUSE read.
	const shrunkSize = 1500
	if code := wfs.SetAttr(nil, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{
			InHeader: fuse.InHeader{NodeId: createOut.NodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
			Valid:    fuse.FATTR_SIZE,
			Size:     shrunkSize,
		},
	}, &attrOut); code != fuse.OK {
		t.Fatalf("SetAttr shrink = %v", code)
	}
	if got := readAllViaFUSE(createOut.NodeId, 2048); !bytes.Equal(got, grownExpected[:shrunkSize]) {
		t.Fatalf("read after shrink mismatch: got %d bytes, want %d", len(got), shrunkSize)
	}

	// 4. Open with O_TRUNC and replace content, then read back.
	var openOut fuse.OpenOut
	if status := wfs.Open(nil, &fuse.OpenIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
		Flags:    syscall.O_RDWR | syscall.O_TRUNC,
	}, &openOut); status != fuse.OK {
		t.Fatalf("Open(O_RDWR|O_TRUNC) = %v", status)
	}
	replacement := []byte("freshly truncated and rewritten encrypted file")
	if _, code := wfs.Write(nil, &fuse.WriteIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       openOut.Fh,
		Offset:   0,
	}, replacement); code != fuse.OK {
		t.Fatalf("replacement Write = %v", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: openOut.Fh})
	if got := readAllViaFUSE(createOut.NodeId, 256); !bytes.Equal(got, replacement) {
		t.Fatalf("read after O_TRUNC replacement = %q, want %q", got, replacement)
	}

	// 5. Truncate to 0 bytes via Open(O_TRUNC) and confirm empty read.
	if status := wfs.Open(nil, &fuse.OpenIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId, Caller: fuse.Caller{Owner: fuse.Owner{Uid: 123, Gid: 456}}},
		Flags:    syscall.O_WRONLY | syscall.O_TRUNC,
	}, &openOut); status != fuse.OK {
		t.Fatalf("Open(O_WRONLY|O_TRUNC) = %v", status)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: openOut.Fh})
	if got := readAllViaFUSE(createOut.NodeId, 256); len(got) != 0 {
		t.Fatalf("read after 0-byte O_TRUNC = %d bytes, want 0", len(got))
	}
}

func TestCSISSES3MultiWriteIsLinearON(t *testing.T) {
	wfs, _, gw := newCSISSES3TestMount(t)

	var createOut fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_RDWR), "linear.bin", &createOut); code != fuse.OK {
		t.Fatalf("Create = %v", code)
	}
	// Reset counters after Create's initial 0-byte encrypted POST.
	gw.getCalls.Store(0)
	gw.postCalls.Store(0)

	const (
		chunkSize = 4096
		numChunks = 512 // 2 MiB total in 4 KiB writes
		totalSize = chunkSize * numChunks
	)
	payload := make([]byte, totalSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < numChunks; i++ {
		off := uint64(i * chunkSize)
		if n, code := wfs.Write(nil, &fuse.WriteIn{
			InHeader: fuse.InHeader{NodeId: createOut.NodeId},
			Fh:       createOut.Fh,
			Offset:   off,
			Size:     chunkSize,
		}, payload[off:off+chunkSize]); code != fuse.OK || n != chunkSize {
			t.Fatalf("Write chunk %d = (%d, %v)", i, n, code)
		}
	}

	// All 512 buffered writes must issue ZERO S3 GETs and ZERO S3 POSTs.
	if gets, posts := gw.getCalls.Load(), gw.postCalls.Load(); gets != 0 || posts != 0 {
		t.Fatalf("during 512 staged writes: gets=%d posts=%d, want 0/0", gets, posts)
	}

	// GetAttr and Read on the open handle before Flush must reflect staged writes.
	var attrOut fuse.AttrOut
	if code := wfs.GetAttr(nil, &fuse.GetAttrIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}}, &attrOut); code != fuse.OK {
		t.Fatalf("GetAttr before Flush = %v", code)
	}
	if attrOut.Size != totalSize {
		t.Fatalf("GetAttr size before Flush = %d, want %d", attrOut.Size, totalSize)
	}
	sample := make([]byte, 512)
	const sampleOff = 1<<20 + 123
	res, status := wfs.Read(nil, &fuse.ReadIn{
		InHeader: fuse.InHeader{NodeId: createOut.NodeId},
		Fh:       createOut.Fh,
		Offset:   sampleOff,
		Size:     uint32(len(sample)),
	}, sample)
	if status != fuse.OK {
		t.Fatalf("Read before Flush = %v", status)
	}
	gotSample, _ := res.Bytes(sample)
	if !bytes.Equal(gotSample, payload[sampleOff:sampleOff+len(sample)]) {
		t.Fatal("Read before Flush did not return staged bytes")
	}

	// Flush must publish the full 2 MiB file in exactly ONE S3 POST and zero GETs.
	if code := wfs.Flush(nil, &fuse.FlushIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh}); code != fuse.OK {
		t.Fatalf("Flush = %v", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: createOut.NodeId}, Fh: createOut.Fh})

	if gets, posts := gw.getCalls.Load(), gw.postCalls.Load(); gets != 0 || posts != 1 {
		t.Fatalf("after Flush of 512 writes: gets=%d posts=%d, want 0/1", gets, posts)
	}

	raw, ok := gw.decrypted("/b/pvc1/linear.bin")
	if !ok || !bytes.Equal(raw, payload) {
		t.Fatalf("decrypted gateway content mismatch: ok=%v len=%d want=%d", ok, len(raw), len(payload))
	}
}

func TestCSISSES3ConcurrentWritesDoNotBlockOtherFiles(t *testing.T) {
	wfs, _, gw := newCSISSES3TestMount(t)

	var outA, outB fuse.CreateOut
	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_WRONLY), "fileA.bin", &outA); code != fuse.OK {
		t.Fatalf("Create A = %v", code)
	}
	if _, code := wfs.Write(nil, &fuse.WriteIn{InHeader: fuse.InHeader{NodeId: outA.NodeId}, Fh: outA.Fh}, []byte("payload-A")); code != fuse.OK {
		t.Fatalf("Write A = %v", code)
	}

	// Block fileA's Flush inside the gateway; fileB must still Create, Write, and
	// Flush without waiting for fileA.
	gw.blockKey = "/b/pvc1/fileA.bin"
	gw.block = make(chan struct{})
	gw.blockHit = make(chan struct{}, 1)

	flushADone := make(chan fuse.Status, 1)
	go func() {
		flushADone <- wfs.Flush(nil, &fuse.FlushIn{InHeader: fuse.InHeader{NodeId: outA.NodeId}, Fh: outA.Fh})
	}()

	select {
	case <-gw.blockHit:
	case <-time.After(5 * time.Second):
		t.Fatal("fileA Flush did not reach gateway")
	}

	if code := wfs.Create(nil, createIn(syscall.O_CREAT|syscall.O_WRONLY), "fileB.bin", &outB); code != fuse.OK {
		t.Fatalf("Create B while A flushing = %v", code)
	}
	if _, code := wfs.Write(nil, &fuse.WriteIn{InHeader: fuse.InHeader{NodeId: outB.NodeId}, Fh: outB.Fh}, []byte("payload-B")); code != fuse.OK {
		t.Fatalf("Write B while A flushing = %v", code)
	}
	if code := wfs.Flush(nil, &fuse.FlushIn{InHeader: fuse.InHeader{NodeId: outB.NodeId}, Fh: outB.Fh}); code != fuse.OK {
		t.Fatalf("Flush B while A flushing = %v", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: outB.NodeId}, Fh: outB.Fh})

	close(gw.block)
	if code := <-flushADone; code != fuse.OK {
		t.Fatalf("Flush A = %v, want OK", code)
	}
	wfs.Release(nil, &fuse.ReleaseIn{InHeader: fuse.InHeader{NodeId: outA.NodeId}, Fh: outA.Fh})

	if rawA, ok := gw.decrypted("/b/pvc1/fileA.bin"); !ok || string(rawA) != "payload-A" {
		t.Fatalf("fileA = %q (ok=%v)", rawA, ok)
	}
	if rawB, ok := gw.decrypted("/b/pvc1/fileB.bin"); !ok || string(rawB) != "payload-B" {
		t.Fatalf("fileB = %q (ok=%v)", rawB, ok)
	}
}
