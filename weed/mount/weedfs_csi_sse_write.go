package mount

import (
	"bytes"
	"context"
	"errors"
	"io"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/seaweedfs/go-fuse/v2/fuse"
	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/glog"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/util"
	"google.golang.org/protobuf/proto"
)

// Bound per-file and mount-wide staged plaintext memory. Writes buffer in
// memory and publish once on Flush/Fsync/Release so sequential writes stay
// O(N) instead of rewriting the full object on every FUSE Write.
const (
	maxCSIEncryptedFileBytes  = 16 << 20
	maxCSIEncryptedTotalBytes = 128 << 20
)

// sseCSIStage holds buffered plaintext writes for one open SSE-S3 file handle
// until Flush/Fsync/Release publishes them in a single conditional S3 upload.
// Mutations are serialized under wfs.fhLockTable[fh.fh] (ExclusiveLock) and
// fh.entryLock (Lock) so concurrent Readers holding fh.entryLock.RLock() can
// safely serve read-your-own-writes.
type sseCSIStage struct {
	baseETag      string
	baseInode     uint64
	baseCrtime    int64
	baseSize      uint64
	buf           []byte
	reservedBytes int64
	chargedQuota  int64
	dirty         bool
}

func (fh *FileHandle) hasDirtySSEStage() bool {
	fh.entryLock.RLock()
	dirty := fh.sseStage != nil && fh.sseStage.dirty
	fh.entryLock.RUnlock()
	return dirty
}

func (wfs *WFS) reserveCSIStagedBytes(delta int64) bool {
	if delta <= 0 {
		return true
	}
	for {
		cur := wfs.sseCSIStagedBytes.Load()
		if cur+delta > maxCSIEncryptedTotalBytes {
			return false
		}
		if wfs.sseCSIStagedBytes.CompareAndSwap(cur, cur+delta) {
			return true
		}
	}
}

func (wfs *WFS) releaseCSIStagedBytes(delta int64) {
	if delta <= 0 {
		return
	}
	if wfs.sseCSIStagedBytes.Add(-delta) < 0 {
		wfs.sseCSIStagedBytes.Store(0)
	}
}

// dropCSIStageLocked clears fh.sseStage and releases its staged memory budget.
// When refundQuota is true (e.g. unlinked file, 4xx rejection, or abandoned
// dirty data), any quota bytes charged for this stage are refunded as well.
// Caller must hold wfs.fhLockTable[fh.fh] ExclusiveLock.
func (wfs *WFS) dropCSIStageLocked(fh *FileHandle, refundQuota bool) {
	fh.entryLock.Lock()
	stage := fh.sseStage
	fh.sseStage = nil
	fh.entryLock.Unlock()
	if stage == nil {
		return
	}
	wfs.releaseCSIStagedBytes(stage.reservedBytes)
	if refundQuota && stage.chargedQuota > 0 {
		wfs.SubtractUncommittedBytes(stage.chargedQuota)
	}
}

func (wfs *WFS) ensureCSIStageCapLocked(stage *sseCSIStage, need int) bool {
	if need <= cap(stage.buf) {
		return true
	}
	newCap := cap(stage.buf) * 2
	if newCap < need {
		newCap = need
	}
	if newCap > maxCSIEncryptedFileBytes {
		newCap = maxCSIEncryptedFileBytes
	}
	delta := int64(newCap) - stage.reservedBytes
	if !wfs.reserveCSIStagedBytes(delta) {
		return false
	}
	next := make([]byte, len(stage.buf), newCap)
	copy(next, stage.buf)
	stage.buf = next
	stage.reservedBytes = int64(newCap)
	return true
}

func sseCSIBaseETag(base *filer_pb.Entry, oldSize uint64) string {
	etag := sseObjectETag(base)
	if len(base.GetExtended()[s3_constants.ExtETagKey]) == 0 &&
		len(base.GetAttributes().GetMd5()) == 0 &&
		len(base.GetChunks()) == 0 &&
		oldSize == uint64(len(base.Content)) {
		if inline, ok := filer.ETagOfInlineContent(base); ok {
			etag = `"` + inline + `"`
		}
	}
	return etag
}

func (wfs *WFS) validateCSIEncryptedBase(path util.FullPath, fh *FileHandle, base *filer_pb.Entry) (uint64, int64, fuse.Status) {
	inode, crtime, linked := fh.fileIdentity()
	a := base.GetAttributes()
	if a == nil || base.GetIsDirectory() || inode == 0 || a.GetInode() != inode || a.GetCrtime() != crtime ||
		linked || len(base.GetHardLinkId()) != 0 || a.GetSymlinkTarget() != "" || base.GetRemoteEntry() != nil ||
		(a.GetFileMode()&syscall.S_IFMT != 0 && a.GetFileMode()&syscall.S_IFMT != syscall.S_IFREG) {
		return 0, 0, fuse.ENOTSUP
	}
	if sse := base.SSEType(); sse != filer_pb.SSEType_NONE && sse != filer_pb.SSEType_SSE_S3 {
		return 0, 0, fuse.ENOTSUP
	}
	if worm, _ := wfs.wormEnforcedForEntry(path, base); worm {
		return 0, 0, fuse.EPERM
	}
	return inode, crtime, fuse.OK
}

// initCSIStageLocked initializes fh.sseStage from the authoritative Filer entry
// and, only when an existing non-empty file is partially modified or appended
// to, fetches its plaintext once from the S3 gateway.
// Caller must hold wfs.fhLockTable[fh.fh] ExclusiveLock.
func (wfs *WFS) initCSIStageLocked(ctx context.Context, fh *FileHandle, offset, dataLen uint64, appendWrite bool, resize *uint64) (*sseCSIStage, fuse.Status) {
	path := fh.FullPath()
	base, _, err := wfs.lookupFilerEntry(ctx, path)
	if err != nil {
		return nil, csiEncryptedWriteError(err)
	}
	inode, crtime, status := wfs.validateCSIEncryptedBase(path, fh, base)
	if status != fuse.OK {
		return nil, status
	}
	reader := wfs.option.SSES3Reader
	key, ok := reader.objectKey(string(path))
	if !ok {
		return nil, fuse.EACCES
	}
	oldSize := filer.FileSize(base)
	effectiveOffset := offset
	if resize == nil && appendWrite {
		effectiveOffset = oldSize
	}
	if resize == nil && (effectiveOffset > maxCSIEncryptedFileBytes || dataLen > maxCSIEncryptedFileBytes-effectiveOffset) {
		return nil, fuse.Status(syscall.EFBIG)
	}
	targetSize := oldSize
	if resize != nil {
		targetSize = *resize
	} else if end := effectiveOffset + dataLen; end > targetSize {
		targetSize = end
	}
	if targetSize > maxCSIEncryptedFileBytes {
		return nil, fuse.Status(syscall.EFBIG)
	}

	etag := sseCSIBaseETag(base, oldSize)
	keep := oldSize
	if resize != nil && *resize < keep {
		keep = *resize
	}
	var buf []byte
	var reserved int64
	if keep > 0 && !(resize == nil && effectiveOffset == 0 && dataLen >= keep) {
		if !wfs.reserveCSIStagedBytes(int64(keep)) {
			return nil, fuse.Status(syscall.ENOMEM)
		}
		buf = make([]byte, int(keep))
		reserved = int64(keep)
		obj, err := reader.getObject(ctx, &s3.GetObjectInput{
			Bucket:  aws.String(reader.bucket),
			Key:     aws.String(key),
			IfMatch: aws.String(etag),
		})
		if err != nil {
			wfs.releaseCSIStagedBytes(reserved)
			return nil, csiEncryptedWriteError(err)
		}
		_, err = io.ReadFull(obj.Body, buf[:keep])
		obj.Body.Close()
		if err != nil || aws.ToInt64(obj.ContentLength) != int64(oldSize) || aws.ToString(obj.ETag) != etag {
			wfs.releaseCSIStagedBytes(reserved)
			return nil, fuse.EIO
		}
	}
	stage := &sseCSIStage{
		baseETag:      etag,
		baseInode:     inode,
		baseCrtime:    crtime,
		baseSize:      oldSize,
		buf:           buf,
		reservedBytes: reserved,
	}
	return stage, fuse.OK
}

// stageCSIEncryptedWrite buffers one FUSE Write in fh.sseStage without hitting
// the S3 gateway on every write call, keeping multi-write sequences O(N).
func (wfs *WFS) stageCSIEncryptedWrite(ctx context.Context, fh *FileHandle, offset uint64, data []byte, appendWrite bool) fuse.Status {
	if !appendWrite && (offset > maxCSIEncryptedFileBytes || uint64(len(data)) > maxCSIEncryptedFileBytes-offset) {
		return fuse.Status(syscall.EFBIG)
	}
	if wfs.shuttingDown.Load() {
		return fuse.EIO
	}
	fhActiveLock := wfs.fhLockTable.AcquireLock("sseS3CSIWrite", fh.fh, util.ExclusiveLock)
	defer wfs.fhLockTable.ReleaseLock(fh.fh, fhActiveLock)
	if wfs.shuttingDown.Load() {
		return fuse.EIO
	}
	if fh.isDeleted || fh.dirtyMetadata {
		return fuse.Status(syscall.ESTALE)
	}

	stage := fh.sseStage
	createdStage := false
	if stage == nil {
		var status fuse.Status
		stage, status = wfs.initCSIStageLocked(ctx, fh, offset, uint64(len(data)), appendWrite, nil)
		if status != fuse.OK {
			return status
		}
		createdStage = true
	}
	if appendWrite {
		offset = uint64(len(stage.buf))
	}
	if offset > maxCSIEncryptedFileBytes || uint64(len(data)) > maxCSIEncryptedFileBytes-offset {
		if createdStage {
			wfs.releaseCSIStagedBytes(stage.reservedBytes)
		}
		return fuse.Status(syscall.EFBIG)
	}
	newEnd := offset + uint64(len(data))
	newSize := uint64(len(stage.buf))
	if newEnd > newSize {
		newSize = newEnd
	}

	var quotaDelta int64
	peakCharged := stage.baseSize + uint64(stage.chargedQuota)
	if newSize > peakCharged {
		growth := newSize - peakCharged
		if wfs.isOverQuotaAfter(growth) {
			if createdStage {
				wfs.releaseCSIStagedBytes(stage.reservedBytes)
			}
			return fuse.Status(syscall.ENOSPC)
		}
		wfs.AddUncommittedBytes(int64(growth))
		stage.chargedQuota += int64(growth)
		quotaDelta = int64(growth)
	}

	fh.entryLock.Lock()
	if int(newSize) > len(stage.buf) {
		if !wfs.ensureCSIStageCapLocked(stage, int(newSize)) {
			fh.entryLock.Unlock()
			if quotaDelta > 0 {
				wfs.SubtractUncommittedBytes(quotaDelta)
				stage.chargedQuota -= quotaDelta
			}
			if createdStage {
				wfs.releaseCSIStagedBytes(stage.reservedBytes)
			}
			return fuse.Status(syscall.ENOMEM)
		}
		clear(stage.buf[len(stage.buf):int(newSize)])
		stage.buf = stage.buf[:int(newSize)]
	}
	copy(stage.buf[offset:], data)
	stage.dirty = true
	if createdStage {
		fh.sseStage = stage
	}

	now := time.Now()
	fh.entry.Lock()
	if fh.entry.Entry != nil && fh.entry.Entry.Attributes != nil {
		fh.entry.Entry.Attributes.FileSize = uint64(len(stage.buf))
		fh.entry.Entry.Attributes.Mtime = now.Unix()
		fh.entry.Entry.Attributes.MtimeNs = int32(now.Nanosecond())
		fh.entry.Entry.Attributes.Ctime = now.Unix()
		fh.entry.Entry.Attributes.CtimeNs = int32(now.Nanosecond())
	}
	fh.entry.Unlock()
	fh.entryLock.Unlock()

	wfs.invalidateOpenMtimeCache(fh.inode)
	return fuse.OK
}

// commitCSIStageLocked publishes fh.sseStage in one conditional S3 upload and
// updates both the handle and metaCache with the Filer-acknowledged entry.
// Caller must hold lockFlushTarget(fh) (publication lock + fhLockTable ExclusiveLock).
func (wfs *WFS) commitCSIStageLocked(ctx context.Context, fh *FileHandle, path util.FullPath, dirPath string, stage *sseCSIStage) fuse.Status {
	reader := wfs.option.SSES3Reader
	if _, ok := reader.objectKey(string(path)); !ok {
		return fuse.EACCES
	}
	size := int64(len(stage.buf))
	newETag, err := reader.putFileWithPlacement(ctx, wfs.option.FilerMountRootPath, string(path), stage.baseETag, wfs.option.Collection, stage.baseInode, bytes.NewReader(stage.buf), size)
	if err != nil {
		if isClientRejectedS3Error(err) {
			wfs.dropCSIStageLocked(fh, true)
		}
		return csiEncryptedWriteError(err)
	}
	ack, version, err := wfs.lookupFilerEntry(ctx, path)
	if err != nil || ack.GetAttributes().GetInode() != stage.baseInode || sseObjectETag(ack) != newETag {
		wfs.dropCSIStageLocked(fh, false)
		return fuse.EIO
	}
	fh.entryLock.Lock()
	fh.SetEntry(ack)
	fh.setAuthoritativeBase(proto.Clone(ack).(*filer_pb.Entry))
	fh.advanceEntryVersion(version.tsNs, version.signature)
	fh.sseStage = nil
	fh.entryLock.Unlock()
	wfs.releaseCSIStagedBytes(stage.reservedBytes)

	if wfs.metaCache != nil {
		cachedAck := proto.Clone(ack).(*filer_pb.Entry)
		wfs.mapPbIdFromLocalToFiler(cachedAck)
		if event := metadataUpdateEvent(dirPath, cachedAck); event != nil {
			event.TsNs = version.tsNs
			if applyErr := wfs.applyLocalMetadataEvent(context.Background(), event); applyErr != nil {
				glog.Warningf("sseS3CSIWrite %s: best-effort metadata apply failed: %v", path, applyErr)
				wfs.inodeToPath.InvalidateChildrenCache(util.FullPath(dirPath))
			}
		}
	}
	wfs.invalidateOpenMtimeCache(fh.inode)
	return fuse.OK
}

// flushCSIEncryptedFile commits any buffered SSE-S3 writes on fh in one S3
// gateway request. Clean handles return immediately without taking any locks
// beyond a quick RLock check.
func (wfs *WFS) flushCSIEncryptedFile(ctx context.Context, fh *FileHandle) fuse.Status {
	if fh == nil || !fh.hasDirtySSEStage() {
		return fuse.OK
	}
	dir, name := fh.FullPath().DirAndName()
	path, dirPath, _, unlock, err := wfs.lockFlushTarget(fh, "sseS3CSIFlush", dir, name)
	if err != nil {
		return fuse.EIO
	}
	defer unlock()

	stage := fh.sseStage
	if stage == nil || !stage.dirty {
		return fuse.OK
	}
	if fh.isDeleted {
		wfs.dropCSIStageLocked(fh, true)
		return fuse.OK
	}
	if ctx == nil {
		ctx = context.Background()
	}
	flushCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return wfs.commitCSIStageLocked(flushCtx, fh, path, dirPath, stage)
}

// flushOpenCSIHandle flushes any dirty staged SSE-S3 writes on inode before
// non-size metadata mutations (chmod, chown, utimens, setxattr, removexattr)
// snapshot the entry.
func (wfs *WFS) flushOpenCSIHandle(ctx context.Context, inode uint64) fuse.Status {
	if !wfs.option.SSES3CSIWrite {
		return fuse.OK
	}
	if fh, found := wfs.fhMap.FindFileHandle(inode); found && fh.hasDirtySSEStage() {
		return wfs.flushCSIEncryptedFile(ctx, fh)
	}
	return fuse.OK
}

// resizeCSIEncryptedFile resizes fh (incorporating any staged writes) and
// publishes the new encrypted file synchronously to the S3 gateway.
func (wfs *WFS) resizeCSIEncryptedFile(ctx context.Context, fh *FileHandle, size uint64) fuse.Status {
	if size > maxCSIEncryptedFileBytes {
		return fuse.Status(syscall.EFBIG)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	resizeCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	dir, name := fh.FullPath().DirAndName()
	path, dirPath, _, unlock, err := wfs.lockFlushTarget(fh, "sseS3CSIResize", dir, name)
	if err != nil {
		return fuse.EIO
	}
	defer unlock()
	if fh.isDeleted || fh.dirtyMetadata || wfs.shuttingDown.Load() {
		return fuse.Status(syscall.ESTALE)
	}

	stage := fh.sseStage
	createdStage := false
	if stage == nil {
		var status fuse.Status
		stage, status = wfs.initCSIStageLocked(resizeCtx, fh, 0, 0, false, &size)
		if status != fuse.OK {
			return status
		}
		createdStage = true
	}

	var quotaDelta int64
	peakCharged := stage.baseSize + uint64(stage.chargedQuota)
	if size > peakCharged {
		growth := size - peakCharged
		if wfs.isOverQuotaAfter(growth) {
			if createdStage {
				wfs.releaseCSIStagedBytes(stage.reservedBytes)
			}
			return fuse.Status(syscall.ENOSPC)
		}
		wfs.AddUncommittedBytes(int64(growth))
		stage.chargedQuota += int64(growth)
		quotaDelta = int64(growth)
	}

	fh.entryLock.Lock()
	if int(size) > len(stage.buf) {
		if !wfs.ensureCSIStageCapLocked(stage, int(size)) {
			fh.entryLock.Unlock()
			if quotaDelta > 0 {
				wfs.SubtractUncommittedBytes(quotaDelta)
				stage.chargedQuota -= quotaDelta
			}
			if createdStage {
				wfs.releaseCSIStagedBytes(stage.reservedBytes)
			}
			return fuse.Status(syscall.ENOMEM)
		}
		clear(stage.buf[len(stage.buf):int(size)])
		stage.buf = stage.buf[:int(size)]
	} else {
		stage.buf = stage.buf[:int(size)]
	}
	stage.dirty = true
	if createdStage {
		fh.sseStage = stage
	}
	fh.entryLock.Unlock()

	return wfs.commitCSIStageLocked(resizeCtx, fh, path, dirPath, stage)
}

func isClientRejectedS3Error(err error) bool {
	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) {
		code := respErr.HTTPStatusCode()
		return code >= 400 && code < 500
	}
	return false
}

func csiEncryptedWriteError(err error) fuse.Status {
	if err == nil {
		return fuse.OK
	}
	if errors.Is(err, context.Canceled) {
		return fuse.EINTR
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "AccessDenied":
			return fuse.EACCES
		case "PreconditionFailed", "NoSuchKey":
			return fuse.Status(syscall.ESTALE)
		}
	}
	if errors.Is(err, filer_pb.ErrNotFound) {
		return fuse.Status(syscall.ESTALE)
	}
	return fuse.EIO
}

func (wfs *WFS) setHandleAttr(attr *fuse.Attr, inode uint64, fh *FileHandle) {
	fhActiveLock := wfs.fhLockTable.AcquireLock("setHandleAttr", fh.fh, util.SharedLock)
	fh.entry.RLock()
	wfs.setAttrByPbEntry(attr, inode, fh.entry.Entry, true)
	fh.entry.RUnlock()
	wfs.fhLockTable.ReleaseLock(fh.fh, fhActiveLock)
}

func (wfs *WFS) outputHandleEntry(out *fuse.EntryOut, inode uint64, fh *FileHandle) {
	fhActiveLock := wfs.fhLockTable.AcquireLock("outputHandleEntry", fh.fh, util.SharedLock)
	fh.entry.RLock()
	wfs.outputPbEntry(out, inode, fh.entry.Entry)
	fh.entry.RUnlock()
	wfs.fhLockTable.ReleaseLock(fh.fh, fhActiveLock)
}

func (wfs *WFS) handleModeMatches(fh *FileHandle, mode uint32) bool {
	fhActiveLock := wfs.fhLockTable.AcquireLock("handleModeMatches", fh.fh, util.SharedLock)
	fh.entry.RLock()
	entryMode := fh.entry.Entry.GetAttributes().GetFileMode()
	fh.entry.RUnlock()
	wfs.fhLockTable.ReleaseLock(fh.fh, fhActiveLock)
	return entryMode&0o7777 == mode&0o7777
}
