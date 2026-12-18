package vm

import (
	"archive/tar"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

func TestIsQCOW2(t *testing.T) {
	dir := shortTempDir(t)
	rawPath := filepath.Join(dir, "raw.img")
	qcowPath := filepath.Join(dir, "qcow.img")
	tinyPath := filepath.Join(dir, "tiny.img")
	linkPath := filepath.Join(dir, "link.img")
	subDir := filepath.Join(dir, "subdir")

	writeFakeRawImage(t, rawPath)
	writeFakeQCOW2Image(t, qcowPath)
	require.NoError(t, os.WriteFile(tinyPath, []byte("QF"), 0o600))
	require.NoError(t, os.Symlink(rawPath, linkPath))
	require.NoError(t, os.Mkdir(subDir, 0o700))

	cases := []struct {
		name     string
		path     string
		wantQCOW bool
		wantErr  bool
	}{
		{name: "raw disk image", path: rawPath, wantQCOW: false},
		{name: "qcow2 magic detected", path: qcowPath, wantQCOW: true},
		{name: "short file under 4 bytes", path: tinyPath, wantQCOW: false},
		{name: "symlink rejected", path: linkPath, wantErr: true},
		{name: "directory rejected", path: subDir, wantErr: true},
		{name: "missing file", path: filepath.Join(dir, "missing.img"), wantErr: true},
		{name: "relative path rejected", path: "relative.img", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := IsQCOW2(tc.path)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantQCOW, got)
		})
	}
}

func TestPrepareRootDisk(t *testing.T) {
	t.Run("copies raw disk and extends sparse APFS size via os.Truncate", func(t *testing.T) {
		dir := shortTempDir(t)
		src := filepath.Join(dir, "extracted.img")
		dst := filepath.Join(dir, "root.img")
		writeFakeRawImage(t, src)
		rec := &chownRecorder{}

		require.NoError(t, PrepareRootDisk(src, dst, config.MinRootDiskGiB, testIdentity(), rec.fn()))

		info, err := os.Lstat(dst)
		require.NoError(t, err)
		assert.Equal(t, int64(config.MinRootDiskGiB)<<30, info.Size())
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		// Verify existing MBR/GPT signature bytes were preserved untouched (never formatted!).
		f, _, err := openRegularNoFollow(dst)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		head := make([]byte, 512)
		_, err = f.Read(head)
		require.NoError(t, err)
		assert.Equal(t, byte(0x55), head[510])
		assert.Equal(t, byte(0xaa), head[511])
	})

	t.Run("resizes raw disk in place", func(t *testing.T) {
		dir := shortTempDir(t)
		dst := filepath.Join(dir, "root.img")
		writeFakeRawImage(t, dst)
		rec := &chownRecorder{}

		require.NoError(t, PrepareRootDisk(dst, dst, config.MinRootDiskGiB, testIdentity(), rec.fn()))

		info, err := os.Lstat(dst)
		require.NoError(t, err)
		assert.Equal(t, int64(config.MinRootDiskGiB)<<30, info.Size())
		call, ok := rec.lastFor(dst)
		require.True(t, ok)
		assert.Equal(t, 499, call.uid)
		assert.Equal(t, 0, call.gid)
	})

	t.Run("rejects QCOW2 before resizing or writing destination", func(t *testing.T) {
		dir := shortTempDir(t)
		src := filepath.Join(dir, "bad.qcow2")
		dst := filepath.Join(dir, "root.img")
		writeFakeQCOW2Image(t, src)

		err := PrepareRootDisk(src, dst, config.MinRootDiskGiB, testIdentity(), nil)
		require.ErrorIs(t, err, ErrQCOW2Unsupported)
		_, statErr := os.Lstat(dst)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("negative preconditions", func(t *testing.T) {
		dir := shortTempDir(t)
		raw := filepath.Join(dir, "raw.img")
		empty := filepath.Join(dir, "empty.img")
		dst := filepath.Join(dir, "root.img")
		symlinkDst := filepath.Join(dir, "link-root.img")
		writeFakeRawImage(t, raw)
		require.NoError(t, os.WriteFile(empty, nil, 0o600))
		require.NoError(t, os.Symlink(raw, symlinkDst))

		require.Error(t, PrepareRootDisk("rel.img", dst, config.MinRootDiskGiB, testIdentity(), nil))
		require.Error(t, PrepareRootDisk(raw, dst, config.MinRootDiskGiB-1, testIdentity(), nil))
		require.Error(t, PrepareRootDisk(raw, dst, config.MaxRootDiskGiB+1, testIdentity(), nil))
		require.Error(t, PrepareRootDisk(empty, dst, config.MinRootDiskGiB, testIdentity(), nil))
		require.Error(t, PrepareRootDisk(empty, empty, config.MinRootDiskGiB, testIdentity(), nil))
		require.Error(t, PrepareRootDisk(raw, symlinkDst, config.MinRootDiskGiB, testIdentity(), nil))
	})

	t.Run("PrepareRootDiskVerified hashes on single O_NOFOLLOW fd and removes temp on mismatch", func(t *testing.T) {
		dir := shortTempDir(t)
		src := filepath.Join(dir, "raw.img")
		dst := filepath.Join(dir, "root.img")
		writeFakeRawImage(t, src)
		digest, err := FileSHA256(src)
		require.NoError(t, err)

		require.Error(t, PrepareRootDiskVerified(src, dst, "badhex", config.MinRootDiskGiB, testIdentity(), nil))
		require.Error(t, PrepareRootDiskVerified(src, src, digest, config.MinRootDiskGiB, testIdentity(), nil))

		err = PrepareRootDiskVerified(src, dst, strings.Repeat("0", 64), config.MinRootDiskGiB, testIdentity(), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "sha256 mismatch")
		assert.False(t, pathExists(dst))

		require.NoError(t, PrepareRootDiskVerified(src, dst, digest, config.MinRootDiskGiB, testIdentity(), nil))
		info, err := os.Lstat(dst)
		require.NoError(t, err)
		assert.Equal(t, int64(config.MinRootDiskGiB)<<30, info.Size())
	})
}

func TestPrepareLocalVolumeDisk(t *testing.T) {
	dir := shortTempDir(t)
	volPath := filepath.Join(dir, "data.img")
	rec := &chownRecorder{}

	require.NoError(t, PrepareLocalVolumeDisk(volPath, 4, testIdentity(), rec.fn()))
	info, err := os.Lstat(volPath)
	require.NoError(t, err)
	assert.Equal(t, int64(4)<<30, info.Size())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	t.Run("negative cases", func(t *testing.T) {
		symlinkDst := filepath.Join(dir, "sym.img")
		require.NoError(t, os.Symlink(volPath, symlinkDst))
		require.Error(t, PrepareLocalVolumeDisk("rel.img", 2, testIdentity(), nil))
		require.Error(t, PrepareLocalVolumeDisk(volPath, 0, testIdentity(), nil))
		require.Error(t, PrepareLocalVolumeDisk(volPath, config.MaxLocalVolumeGiB+1, testIdentity(), nil))
		require.Error(t, PrepareLocalVolumeDisk(symlinkDst, 2, testIdentity(), nil))
	})
}

func TestExtractRawImageFromTarball(t *testing.T) {
	rawBody := make([]byte, 1024)
	rawBody[510] = 0x55
	rawBody[511] = 0xaa

	t.Run("extracts single raw img cleanly with 0600 permissions", func(t *testing.T) {
		dir := shortTempDir(t)
		tarball := filepath.Join(dir, "ubuntu.tar.gz")
		extractDir := filepath.Join(dir, "out")
		require.NoError(t, os.MkdirAll(extractDir, 0o700))

		writeTestTarGz(t, tarball, []tarMember{
			{name: "pax_global_header", typeflag: tar.TypeXGlobalHeader},
			{name: "release/", typeflag: tar.TypeDir},
			{name: "release/README.txt", body: []byte("ignore me")},
			{name: "release/ubuntu-24.04-server-cloudimg-arm64.img", body: rawBody},
		})

		got, err := ExtractRawImageFromTarball(context.Background(), tarball, extractDir)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(extractDir, "ubuntu-24.04-server-cloudimg-arm64.img"), got)
		info, err := os.Lstat(got)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		assert.Equal(t, int64(len(rawBody)), info.Size())

		t.Run("ExtractRawImageFromTarballVerified checks full archive SHA-256 on same fd", func(t *testing.T) {
			vDir := filepath.Join(dir, "verified")
			require.NoError(t, os.MkdirAll(vDir, 0o700))
			digest, err := FileSHA256(tarball)
			require.NoError(t, err)

			require.Error(t, func() error {
				_, e := ExtractRawImageFromTarballVerified(context.Background(), tarball, vDir, "not-hex")
				return e
			}())

			_, err = ExtractRawImageFromTarballVerified(context.Background(), tarball, vDir, strings.Repeat("f", 64))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "sha256 mismatch")
			entries, readErr := os.ReadDir(vDir)
			require.NoError(t, readErr)
			assert.Empty(t, entries)

			gotVerified, err := ExtractRawImageFromTarballVerified(context.Background(), tarball, vDir, digest)
			require.NoError(t, err)
			assert.True(t, pathExists(gotVerified))
		})
	})

	t.Run("rejects QCOW2 image inside tarball", func(t *testing.T) {
		dir := shortTempDir(t)
		tarball := filepath.Join(dir, "qcow.tar.gz")
		extractDir := filepath.Join(dir, "out")
		require.NoError(t, os.MkdirAll(extractDir, 0o700))

		qcowBody := append([]byte{'Q', 'F', 'I', 0xfb}, make([]byte, 512)...)
		writeTestTarGz(t, tarball, []tarMember{
			{name: "bad.img", body: qcowBody},
		})

		_, err := ExtractRawImageFromTarball(context.Background(), tarball, extractDir)
		require.ErrorIs(t, err, ErrQCOW2Unsupported)
	})

	t.Run("rejects zip-slip, absolute path, symlink, hardlink, device node, FIFO, duplicates, and size cap", func(t *testing.T) {
		cases := []struct {
			name    string
			members []tarMember
			wantSub string
		}{
			{
				name:    "zip-slip traversal",
				members: []tarMember{{name: "../evil.img", body: rawBody}},
				wantSub: "path traversal",
			},
			{
				name:    "nested zip-slip traversal",
				members: []tarMember{{name: "a/../../evil.img", body: rawBody}},
				wantSub: "path traversal",
			},
			{
				name:    "absolute path member",
				members: []tarMember{{name: "/etc/evil.img", body: rawBody}},
				wantSub: "unsafe tar member",
			},
			{
				name: "trailing symlink member cleans up extracted img",
				members: []tarMember{
					{name: "disk.img", body: rawBody},
					{name: "escape", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
				},
				wantSub: "unsupported tar member",
			},
			{
				name:    "hardlink member rejected",
				members: []tarMember{{name: "hl", typeflag: tar.TypeLink, linkname: "disk.img"}},
				wantSub: "unsupported tar member",
			},
			{
				name:    "char device node rejected",
				members: []tarMember{{name: "devnull", typeflag: tar.TypeChar}},
				wantSub: "unsupported tar member",
			},
			{
				name:    "FIFO node rejected",
				members: []tarMember{{name: "pipe", typeflag: tar.TypeFifo}},
				wantSub: "unsupported tar member",
			},
			{
				name:    "no img member",
				members: []tarMember{{name: "README.txt", body: []byte("no image")}},
				wantSub: "no raw .img",
			},
			{
				name: "multiple img members",
				members: []tarMember{
					{name: "one.img", body: rawBody},
					{name: "two.img", body: rawBody},
				},
				wantSub: "multiple .img",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := shortTempDir(t)
				tarball := filepath.Join(dir, "case.tar.gz")
				extractDir := filepath.Join(dir, "out")
				require.NoError(t, os.MkdirAll(extractDir, 0o700))
				writeTestTarGz(t, tarball, tc.members)

				_, err := ExtractRawImageFromTarball(context.Background(), tarball, extractDir)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantSub)
				// Ensure no leaked .img file remains after error cleanup.
				entries, readErr := os.ReadDir(extractDir)
				require.NoError(t, readErr)
				assert.Empty(t, entries)
			})
		}

		t.Run("rejects image exceeding maxExtractedImgBytes cap", func(t *testing.T) {
			orig := maxExtractedImgBytes
			maxExtractedImgBytes = 512
			t.Cleanup(func() { maxExtractedImgBytes = orig })

			dir := shortTempDir(t)
			tarball := filepath.Join(dir, "big.tar.gz")
			extractDir := filepath.Join(dir, "out")
			require.NoError(t, os.MkdirAll(extractDir, 0o700))
			writeTestTarGz(t, tarball, []tarMember{{name: "big.img", body: rawBody}})

			_, err := ExtractRawImageFromTarball(context.Background(), tarball, extractDir)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "out of allowed bounds")
		})

		t.Run("rejects relative paths, symlink extractDir, and canceled ctx", func(t *testing.T) {
			dir := shortTempDir(t)
			realOut := filepath.Join(dir, "real")
			linkOut := filepath.Join(dir, "link")
			require.NoError(t, os.MkdirAll(realOut, 0o700))
			require.NoError(t, os.Symlink(realOut, linkOut))
			tarball := filepath.Join(dir, "a.tar.gz")
			writeTestTarGz(t, tarball, []tarMember{{name: "disk.img", body: rawBody}})

			_, err := ExtractRawImageFromTarball(context.Background(), "rel.tar.gz", realOut)
			require.Error(t, err)
			_, err = ExtractRawImageFromTarball(context.Background(), tarball, linkOut)
			require.Error(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err = ExtractRawImageFromTarball(ctx, tarball, realOut)
			require.ErrorIs(t, err, context.Canceled)
		})
	})
}

func TestFileSHA256AndVerify(t *testing.T) {
	dir := shortTempDir(t)
	binPath := filepath.Join(dir, "vfkit")
	expected := writeFakeBinary(t, binPath, []byte("vfkit-binary-bytes"))

	got, err := FileSHA256(binPath)
	require.NoError(t, err)
	assert.Equal(t, expected, got)
	require.NoError(t, VerifyFileSHA256(binPath, expected))

	require.Error(t, VerifyFileSHA256(binPath, strings.Repeat("0", 64)))
	require.Error(t, VerifyFileSHA256(binPath, strings.ToUpper(expected)))
	require.Error(t, VerifyFileSHA256(binPath, "short"))
	require.Error(t, VerifyFileSHA256(dir, expected))
	require.Error(t, VerifyFileSHA256("relative", expected))
}

func TestSameFilesystem(t *testing.T) {
	dir := shortTempDir(t)
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	require.NoError(t, os.WriteFile(a, []byte("a"), 0o600))
	require.NoError(t, os.WriteFile(b, []byte("b"), 0o600))

	same, err := SameFilesystem(a, b)
	require.NoError(t, err)
	assert.True(t, same)

	diffStat := func(p string, st *unix.Stat_t) error {
		if p == a {
			st.Dev = 10
		} else {
			st.Dev = 20
		}
		return nil
	}
	same, err = SameFilesystemWithStat(a, b, diffStat)
	require.NoError(t, err)
	assert.False(t, same)

	_, err = SameFilesystemWithStat("rel", b, diffStat)
	require.Error(t, err)
	_, err = SameFilesystemWithStat(a, b, func(string, *unix.Stat_t) error { return unix.ENOENT })
	require.Error(t, err)
}

func TestWriteAndCopyFileAtomicOwned(t *testing.T) {
	dir := shortTempDir(t)
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "dst.bin")
	link := filepath.Join(dir, "link.bin")
	empty := filepath.Join(dir, "empty.bin")

	require.NoError(t, WriteFileAtomic(src, []byte("efi-nvram-data"), 0o600))
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	require.NoError(t, os.Symlink(src, link))

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	rec := &chownRecorder{}
	require.NoError(t, CopyFileAtomicOwned(src, dst, 0o600, 499, 0, rec.fn()))
	got, err := root.ReadFile("dst.bin")
	require.NoError(t, err)
	assert.Equal(t, []byte("efi-nvram-data"), got)

	// Rejects symlink destination and empty source.
	require.Error(t, WriteFileAtomic(link, []byte("x"), 0o600))
	require.Error(t, CopyFileAtomicOwned(src, link, 0o600, 499, 0, nil))
	require.Error(t, CopyFileAtomicOwned(empty, dst, 0o600, 499, 0, nil))
	require.Error(t, WriteFileAtomic("relative", []byte("x"), 0o600))

	// Chown failure cleans up temp file and leaves destination unchanged.
	failRec := &chownRecorder{errOn: map[string]error{"*": errors.New("denied")}}
	require.Error(t, WriteFileAtomicOwned(dst, []byte("new-data"), 0o600, 499, 0, failRec.fn()))
	after, err := root.ReadFile("dst.bin")
	require.NoError(t, err)
	assert.Equal(t, []byte("efi-nvram-data"), after)
}
