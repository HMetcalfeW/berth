package vm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

const (
	tarPath      = "/usr/bin/tar"
	bytesPerGiB  = int64(1) << 30
	sha256HexLen = 64
)

var (
	qcow2Magic           = []byte{'Q', 'F', 'I', 0xfb}
	maxExtractedImgBytes = int64(8) << 30
)

// IsQCOW2 checks whether path begins with the 4-byte QCOW2 magic header ("QFI\xfb").
// Symlinks and non-regular files are rejected.
func IsQCOW2(path string) (bool, error) {
	f, info, err := openRegularNoFollow(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	if info.Size() < int64(len(qcow2Magic)) {
		return false, nil
	}
	var header [4]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return false, fmt.Errorf("read disk header %q: %w", path, err)
	}
	return bytes.Equal(header[:], qcow2Magic), nil
}

// PrepareRootDisk validates that srcPath is a raw (non-QCOW2) disk image on a single
// O_NOFOLLOW file descriptor and writes or resizes dstPath as a sparse APFS raw disk
// of sizeGiB GiB with 0600 _berth:wheel custody. It never formats root.img.
func PrepareRootDisk(srcPath, dstPath string, sizeGiB int, ids HostIdentity, chown ChownFunc) error {
	return prepareRootDisk(srcPath, dstPath, "", sizeGiB, ids, chown)
}

// PrepareRootDiskVerified validates srcPath's SHA-256 digest and raw (non-QCOW2) header
// on the SAME O_NOFOLLOW file descriptor used to copy into dstPath, removing the staged
// temp file if verification fails (eliminating verify-then-swap TOCTOU).
func PrepareRootDiskVerified(srcPath, dstPath, expectedSHA256 string, sizeGiB int, ids HostIdentity, chown ChownFunc) error {
	if !isLowerHex64(expectedSHA256) {
		return fmt.Errorf("expected sha256 %q must be 64 lowercase hex characters", expectedSHA256)
	}
	if srcPath == dstPath {
		return errors.New("verified root disk copy requires distinct source and destination paths")
	}
	return prepareRootDisk(srcPath, dstPath, expectedSHA256, sizeGiB, ids, chown)
}

func prepareRootDisk(srcPath, dstPath, expectedSHA256 string, sizeGiB int, ids HostIdentity, chown ChownFunc) error {
	if !isCleanAbsPath(srcPath) || !isCleanAbsPath(dstPath) {
		return fmt.Errorf("root disk paths must be clean absolute paths: src=%q dst=%q", srcPath, dstPath)
	}
	if sizeGiB < config.MinRootDiskGiB || sizeGiB > config.MaxRootDiskGiB {
		return fmt.Errorf("root disk size %d GiB must be between %d and %d",
			sizeGiB, config.MinRootDiskGiB, config.MaxRootDiskGiB)
	}
	targetBytes := int64(sizeGiB) * bytesPerGiB
	if srcPath == dstPath {
		return resizeRootInPlace(dstPath, targetBytes, ids, chown)
	}
	return copyAndResizeRoot(srcPath, dstPath, expectedSHA256, targetBytes, ids, chown)
}

func resizeRootInPlace(dstPath string, targetBytes int64, ids HostIdentity, chown ChownFunc) error {
	f, info, err := openRegularNoFollowMode(dstPath, unix.O_RDWR)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := validateRawSizeAndMagic(f, info.Size(), targetBytes, dstPath); err != nil {
		return err
	}
	if err := f.Truncate(targetBytes); err != nil {
		return fmt.Errorf("truncate root disk %q to %d bytes: %w", dstPath, targetBytes, err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod root disk %q: %w", dstPath, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync root disk %q: %w", dstPath, err)
	}
	return applyFileCustody(dstPath, 0o600, ids.ServiceUID, ids.WheelGID, chown)
}

func copyAndResizeRoot(srcPath, dstPath, expectedSHA256 string, targetBytes int64, ids HostIdentity, chown ChownFunc) error {
	if err := rejectNonRegularTarget(dstPath); err != nil {
		return err
	}
	src, info, err := openRegularNoFollow(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	h := sha256.New()
	var reader io.Reader = src
	if expectedSHA256 != "" {
		reader = io.TeeReader(src, h)
	}
	prefix, err := readAndCheckRawPrefix(reader, info.Size(), targetBytes, srcPath)
	if err != nil {
		return err
	}
	return stageTempFile(filepath.Dir(dstPath), dstPath, 0o600, ids.ServiceUID, ids.WheelGID, chown, func(tmp *os.File) error {
		if _, err := tmp.Write(prefix); err != nil {
			return fmt.Errorf("write root disk header %q: %w", srcPath, err)
		}
		if _, err := io.Copy(tmp, reader); err != nil {
			return fmt.Errorf("copy root disk %q: %w", srcPath, err)
		}
		if expectedSHA256 != "" {
			actual := hex.EncodeToString(h.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA256)) != 1 {
				return fmt.Errorf("sha256 mismatch for %q: expected %s, got %s", srcPath, expectedSHA256, actual)
			}
		}
		if err := tmp.Truncate(targetBytes); err != nil {
			return fmt.Errorf("extend sparse root disk to %d bytes: %w", targetBytes, err)
		}
		return nil
	})
}

func validateRawSizeAndMagic(f *os.File, size, targetBytes int64, label string) error {
	_, err := readAndCheckRawPrefix(f, size, targetBytes, label)
	return err
}

func readAndCheckRawPrefix(r io.Reader, size, targetBytes int64, label string) ([]byte, error) {
	if size == 0 {
		return nil, fmt.Errorf("root disk image %q must not be empty", label)
	}
	if size > targetBytes {
		return nil, fmt.Errorf("refusing to shrink root disk %q (%d bytes > target %d bytes)", label, size, targetBytes)
	}
	headerLen := min(size, int64(len(qcow2Magic)))
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("read disk header %q: %w", label, err)
	}
	if len(header) == len(qcow2Magic) && bytes.Equal(header, qcow2Magic) {
		return nil, fmt.Errorf("%w: %q", ErrQCOW2Unsupported, label)
	}
	return header, nil
}

// PrepareLocalVolumeDisk creates an empty sparse raw disk of sizeGiB GiB at dstPath
// using ftruncate with 0600 _berth:wheel custody.
func PrepareLocalVolumeDisk(dstPath string, sizeGiB int, ids HostIdentity, chown ChownFunc) error {
	if !isCleanAbsPath(dstPath) {
		return fmt.Errorf("local volume disk path %q must be a clean absolute path", dstPath)
	}
	if sizeGiB < config.MinLocalVolumeGiB || sizeGiB > config.MaxLocalVolumeGiB {
		return fmt.Errorf("local volume disk size %d GiB must be between %d and %d",
			sizeGiB, config.MinLocalVolumeGiB, config.MaxLocalVolumeGiB)
	}
	if err := rejectNonRegularTarget(dstPath); err != nil {
		return err
	}
	targetBytes := int64(sizeGiB) * bytesPerGiB
	return stageTempFile(filepath.Dir(dstPath), dstPath, 0o600, ids.ServiceUID, ids.WheelGID, chown, func(tmp *os.File) error {
		if err := tmp.Truncate(targetBytes); err != nil {
			return fmt.Errorf("create sparse volume disk %q (%d bytes): %w", dstPath, targetBytes, err)
		}
		return nil
	})
}

// ExtractRawImageFromTarball extracts the single raw (non-QCOW2) .img member from a
// gzip-compressed tar archive using pure-Go archive/tar, rejecting path traversal,
// symlinks, hardlinks, device nodes, FIFOs, and oversized archives.
func ExtractRawImageFromTarball(ctx context.Context, tarballPath, extractDir string) (string, error) {
	return extractRawImageFromTarball(ctx, tarballPath, extractDir, "")
}

// ExtractRawImageFromTarballVerified hashes tarballPath on the SAME O_NOFOLLOW file
// descriptor streamed into gzip/tar extraction and deletes the extracted image if the
// full archive SHA-256 does not equal expectedSHA256.
func ExtractRawImageFromTarballVerified(ctx context.Context, tarballPath, extractDir, expectedSHA256 string) (string, error) {
	if !isLowerHex64(expectedSHA256) {
		return "", fmt.Errorf("expected sha256 %q must be 64 lowercase hex characters", expectedSHA256)
	}
	return extractRawImageFromTarball(ctx, tarballPath, extractDir, expectedSHA256)
}

func extractRawImageFromTarball(ctx context.Context, tarballPath, extractDir, expectedSHA256 string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !isCleanAbsPath(tarballPath) || !isCleanAbsPath(extractDir) {
		return "", errors.New("tarball and extract paths must be clean absolute paths")
	}
	dirInfo, err := os.Lstat(extractDir)
	if err != nil {
		return "", fmt.Errorf("lstat extract dir %q: %w", extractDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return "", fmt.Errorf("extract dir %q must be a real directory", extractDir)
	}
	f, _, err := openRegularNoFollow(tarballPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	var stream io.Reader = f
	if expectedSHA256 != "" {
		stream = io.TeeReader(f, h)
	}
	gzr, err := gzip.NewReader(stream)
	if err != nil {
		return "", fmt.Errorf("open gzip stream %q: %w", tarballPath, err)
	}
	extracted, err := scanAndExtractTarImg(ctx, tar.NewReader(gzr), extractDir)
	closeErr := gzr.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		_ = os.Remove(extracted)
		return "", fmt.Errorf("close gzip stream %q: %w", tarballPath, closeErr)
	}
	if expectedSHA256 != "" {
		if err := finishTarballDigestCheck(stream, h, tarballPath, expectedSHA256); err != nil {
			_ = os.Remove(extracted)
			return "", err
		}
	}
	return extracted, nil
}

func finishTarballDigestCheck(stream io.Reader, h io.Writer, tarballPath, expectedSHA256 string) error {
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return fmt.Errorf("drain tarball %q for sha256: %w", tarballPath, err)
	}
	hasher, ok := h.(interface{ Sum([]byte) []byte })
	if !ok {
		return errors.New("internal hash state invalid")
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA256)) != 1 {
		return fmt.Errorf("sha256 mismatch for %q: expected %s, got %s", tarballPath, expectedSHA256, actual)
	}
	return nil
}

func scanAndExtractTarImg(ctx context.Context, tr *tar.Reader, extractDir string) (string, error) {
	var extracted string
	cleanupOnErr := func() {
		if extracted != "" {
			_ = os.Remove(extracted)
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			cleanupOnErr()
			return "", err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanupOnErr()
			return "", fmt.Errorf("read tar header: %w", err)
		}
		cleanName, err := validateTarHeader(hdr)
		if err != nil {
			cleanupOnErr()
			return "", err
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(filepath.Base(cleanName), ".img") {
			continue
		}
		if extracted != "" {
			cleanupOnErr()
			return "", errors.New("multiple .img files found in archive")
		}
		outPath := filepath.Join(extractDir, filepath.Base(cleanName))
		if err := writeExtractedRawImg(tr, outPath, hdr.Size); err != nil {
			cleanupOnErr()
			return "", err
		}
		extracted = outPath
	}
	if extracted == "" {
		return "", errors.New("no raw .img file found inside archive")
	}
	return extracted, nil
}

func validateTarHeader(hdr *tar.Header) (string, error) {
	if hdr.Typeflag == tar.TypeXGlobalHeader {
		return "", nil
	}
	if hdr.Name == "" || strings.ContainsRune(hdr.Name, '\x00') || strings.HasPrefix(hdr.Name, "/") || strings.HasPrefix(hdr.Name, `\`) {
		return "", fmt.Errorf("unsafe tar member path %q", hdr.Name)
	}
	for seg := range strings.SplitSeq(hdr.Name, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal rejected in tar member %q", hdr.Name)
		}
	}
	clean := filepath.Clean(hdr.Name)
	if clean == ".." || strings.HasPrefix(clean, "../") || filepath.IsAbs(clean) {
		return "", fmt.Errorf("path traversal rejected in tar member %q", hdr.Name)
	}
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeDir:
		return clean, nil
	default:
		return "", fmt.Errorf("unsupported tar member %q type %d", hdr.Name, hdr.Typeflag)
	}
}

func writeExtractedRawImg(tr io.Reader, dstPath string, declaredSize int64) error {
	if declaredSize <= 0 || declaredSize > maxExtractedImgBytes {
		return fmt.Errorf("archive image %q size %d out of allowed bounds (1..%d)",
			dstPath, declaredSize, maxExtractedImgBytes)
	}
	var head [4]byte
	n, err := io.ReadFull(tr, head[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("read image header for %q: %w", dstPath, err)
	}
	if n == len(qcow2Magic) && bytes.Equal(head[:], qcow2Magic) {
		return fmt.Errorf("%w: %q", ErrQCOW2Unsupported, dstPath)
	}
	return stageTempFile(filepath.Dir(dstPath), dstPath, 0o600, 0, 0, nil, func(tmp *os.File) error {
		if _, err := tmp.Write(head[:n]); err != nil {
			return fmt.Errorf("write image header %q: %w", dstPath, err)
		}
		remainingCap := maxExtractedImgBytes - int64(n)
		written, err := io.Copy(tmp, io.LimitReader(tr, remainingCap+1))
		if err != nil {
			return fmt.Errorf("extract image %q: %w", dstPath, err)
		}
		if written > remainingCap {
			return fmt.Errorf("extracted image %q exceeds cap of %d bytes", dstPath, maxExtractedImgBytes)
		}
		return nil
	})
}

// FileSHA256 computes the lowercase hexadecimal SHA-256 digest of a regular file.
func FileSHA256(path string) (string, error) {
	if !isCleanAbsPath(path) {
		return "", fmt.Errorf("sha256 path %q must be a clean absolute path", path)
	}
	//nolint:gosec // callers verify validated absolute paths (e.g., vfkit binary which may be symlinked)
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %q for sha256: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat %q for sha256: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%q must be a regular file", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyFileSHA256 checks that path's SHA-256 digest equals expectedHex using constant-time comparison.
func VerifyFileSHA256(path, expectedHex string) error {
	if !isLowerHex64(expectedHex) {
		return fmt.Errorf("expected sha256 %q must be 64 lowercase hex characters", expectedHex)
	}
	actual, err := FileSHA256(path)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHex)) != 1 {
		return fmt.Errorf("sha256 mismatch for %q: expected %s, got %s", path, expectedHex, actual)
	}
	return nil
}

// SameFilesystem reports whether pathA and pathB reside on the same filesystem device (st_dev).
func SameFilesystem(pathA, pathB string) (bool, error) {
	return SameFilesystemWithStat(pathA, pathB, unix.Stat)
}

// SameFilesystemWithStat reports whether pathA and pathB share st_dev using an injectable statFn.
func SameFilesystemWithStat(pathA, pathB string, statFn StatFunc) (bool, error) {
	if !isCleanAbsPath(pathA) || !isCleanAbsPath(pathB) {
		return false, fmt.Errorf("filesystem comparison paths must be clean absolute paths: %q, %q", pathA, pathB)
	}
	if statFn == nil {
		statFn = unix.Stat
	}
	var stA, stB unix.Stat_t
	if err := statFn(pathA, &stA); err != nil {
		return false, fmt.Errorf("stat %q: %w", pathA, err)
	}
	if err := statFn(pathB, &stB); err != nil {
		return false, fmt.Errorf("stat %q: %w", pathB, err)
	}
	return stA.Dev == stB.Dev, nil
}

// WriteFileAtomic writes data to path via a sibling temp file, fsync, atomic rename,
// and parent directory fsync.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return WriteFileAtomicOwned(path, data, perm, 0, 0, nil)
}

// WriteFileAtomicOwned writes data to path atomically with explicit permissions and ownership
// applied before renaming into place.
func WriteFileAtomicOwned(path string, data []byte, perm os.FileMode, uid, gid uint32, chown ChownFunc) error {
	if !isCleanAbsPath(path) {
		return fmt.Errorf("write target %q must be a clean absolute path", path)
	}
	if err := rejectNonRegularTarget(path); err != nil {
		return err
	}
	return stageTempFile(filepath.Dir(path), path, perm, uid, gid, chown, func(tmp *os.File) error {
		if _, err := tmp.Write(data); err != nil {
			return fmt.Errorf("write %q: %w", path, err)
		}
		return nil
	})
}

// CopyFileAtomicOwned copies regular non-symlink srcPath into dstPath atomically with perm and ownership.
func CopyFileAtomicOwned(srcPath, dstPath string, perm os.FileMode, uid, gid uint32, chown ChownFunc) error {
	if !isCleanAbsPath(srcPath) || !isCleanAbsPath(dstPath) {
		return fmt.Errorf("copy paths must be clean absolute paths: src=%q dst=%q", srcPath, dstPath)
	}
	if err := rejectNonRegularTarget(dstPath); err != nil {
		return err
	}
	src, info, err := openRegularNoFollow(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	if info.Size() == 0 {
		return fmt.Errorf("source file %q must not be empty", srcPath)
	}
	return stageTempFile(filepath.Dir(dstPath), dstPath, perm, uid, gid, chown, func(tmp *os.File) error {
		if _, err := io.Copy(tmp, src); err != nil {
			return fmt.Errorf("copy %q to %q: %w", srcPath, dstPath, err)
		}
		return nil
	})
}

func stageTempFile(
	dir, dstPath string,
	perm os.FileMode,
	uid, gid uint32,
	chown ChownFunc,
	populate func(*os.File) error,
) error {
	tmp, err := os.CreateTemp(dir, ".berth-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := populate(tmp); err != nil {
		return err
	}
	if err := finalizeTempFile(tmp, tmpPath, dstPath, perm, uid, gid, chown); err != nil {
		return err
	}
	committed = true
	return syncDir(dir)
}

func finalizeTempFile(tmp *os.File, tmpPath, dstPath string, perm os.FileMode, uid, gid uint32, chown ChownFunc) error {
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file for %q: %w", dstPath, err)
	}
	if chown != nil {
		uidInt, gidInt, convErr := idPairToInts(uid, gid)
		if convErr != nil {
			return convErr
		}
		if err := chown(tmpPath, uidInt, gidInt); err != nil {
			return fmt.Errorf("chown temp file for %q: %w", dstPath, err)
		}
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("fsync temp file for %q: %w", dstPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %q: %w", dstPath, err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", dstPath, err)
	}
	return nil
}

func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open directory %q for fsync: %w", dir, err)
	}
	f := os.NewFile(uintptr(fd), dir)
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync directory %q: %w", dir, syncErr)
	}
	return closeErr
}

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	return openRegularNoFollowMode(path, unix.O_RDONLY)
}

func openRegularNoFollowMode(path string, accessMode int) (*os.File, os.FileInfo, error) {
	if !isCleanAbsPath(path) {
		return nil, nil, fmt.Errorf("path %q must be a clean absolute path", path)
	}
	fd, err := unix.Open(path, accessMode|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %q: %w", path, err)
	}
	if fd < 0 {
		return nil, nil, fmt.Errorf("open %q: invalid file descriptor", path)
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%q must be a regular file", path)
	}
	return f, info, nil
}

func rejectNonRegularTarget(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("target %q must be a regular file", path)
	}
	return nil
}

func applyFileCustody(path string, perm os.FileMode, uid, gid uint32, chown ChownFunc) error {
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("chmod %q: %w", path, err)
	}
	if chown != nil {
		uidInt, gidInt, convErr := idPairToInts(uid, gid)
		if convErr != nil {
			return convErr
		}
		if err := chown(path, uidInt, gidInt); err != nil {
			return fmt.Errorf("chown %q: %w", path, err)
		}
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
