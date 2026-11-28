package backup

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jms2c/internal/artifact"
	"jms2c/internal/store"
)

const (
	manifestName        = "manifest.json"
	auditBlobsDirName   = "audit-blobs"
	auditDetailsDirName = "audit-details"
)

// Options describes a consistent backup.
type Options struct {
	DBPath     string
	DataDir    string
	ConfigPath string
	OutPath    string
	Version    string

	// ArtifactStore switches the backup into S3 inventory mode:
	// manifest.artifact_objects records every object reference. Local objects
	// are always archived; when ArtifactsCopy is set the S3 object bytes are
	// also streamed into the archive (and checked against their sha256).
	ArtifactStore artifact.Store
	ArtifactsCopy bool
}

// Manifest is stored as the last entry of the archive.
type Manifest struct {
	Format          string            `json:"format"`
	Version         string            `json:"version"`
	CreatedAt       int64             `json:"created_at"`
	Files           map[string]string `json:"files"`
	AuditBlobs      *AuditBlobStats   `json:"audit_blobs,omitempty"`
	AuditDetails    *AuditBlobStats   `json:"audit_details,omitempty"`
	ArtifactObjects []ArtifactObject  `json:"artifact_objects,omitempty"`
}

// ArtifactObject is one entry of the object inventory. It contains no endpoint
// or credential information. StorageRef is authoritative; Key is kept for
// restoring archives produced before R3.
type ArtifactObject struct {
	Key            string            `json:"key"`
	SHA256         string            `json:"sha256"`
	Size           int64             `json:"size"`
	StorageBackend string            `json:"storage_backend"`
	StorageRef     *store.StorageRef `json:"storage_ref,omitempty"`
	ContentType    string            `json:"content_type,omitempty"`
}

// AuditBlobStats summarises data/audit-blobs without listing every file, as
type AuditBlobStats struct {
	Files       int   `json:"files"`
	Bytes       int64 `json:"bytes"`
	GeneratedAt int64 `json:"generated_at"`
}

// Create writes a zip archive containing a consistent SQLite snapshot, the
// link key, the optional privacy and auth keys, config and artifact files.
// Every archive entry uses mode 0600. The archive is written to a temporary
// file and renamed into place.
func Create(ctx context.Context, opts Options) (*Manifest, error) {
	if opts.DBPath == "" || opts.DataDir == "" || opts.OutPath == "" {
		return nil, errors.New("backup: DBPath, DataDir and OutPath are required")
	}
	if opts.ConfigPath == "" {
		opts.ConfigPath = filepath.Join(opts.DataDir, "config.yaml")
	}
	for _, source := range []struct{ label, path string }{
		{"database", opts.DBPath},
		{"config", opts.ConfigPath},
		{"link key", filepath.Join(opts.DataDir, "link.key")},
		{"privacy key", filepath.Join(opts.DataDir, "privacy.key")},
		{"auth key", filepath.Join(opts.DataDir, "auth.key")},
	} {
		if samePath(opts.OutPath, source.path) {
			return nil, fmt.Errorf("backup: output %s must not overwrite the source %s %s", opts.OutPath, source.label, source.path)
		}
	}
	if opts.ArtifactStore == nil && opts.ArtifactsCopy {
		return nil, errors.New("backup: ArtifactsCopy requires ArtifactStore")
	}
	if _, err := os.Stat(opts.ConfigPath); err != nil {
		return nil, fmt.Errorf("backup: config: %w", err)
	}
	for _, name := range []string{"link.key"} {
		if _, err := os.Stat(filepath.Join(opts.DataDir, name)); err != nil {
			return nil, fmt.Errorf("backup: %s: %w", name, err)
		}
	}

	outDir := filepath.Dir(opts.OutPath)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("backup: create output dir: %w", err)
	}
	tmp, err := os.CreateTemp(outDir, ".jms2c-backup-*.zip")
	if err != nil {
		return nil, fmt.Errorf("backup: temp archive: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	zw := zip.NewWriter(tmp)
	manifest := &Manifest{
		Format:    "jms2c-backup-v1",
		Version:   opts.Version,
		CreatedAt: time.Now().Unix(),
		Files:     make(map[string]string),
	}

	snapshot, err := os.CreateTemp(outDir, ".jms2c-db-*.db")
	if err != nil {
		return nil, fmt.Errorf("backup: temp database: %w", err)
	}
	snapshotPath := snapshot.Name()
	_ = snapshot.Close()
	defer func() {
		_ = os.Remove(snapshotPath)
		_ = os.Remove(snapshotPath + "-wal")
		_ = os.Remove(snapshotPath + "-shm")
	}()

	if err := store.BackupTo(ctx, opts.DBPath, snapshotPath); err != nil {
		return nil, err
	}
	if err := addFile(zw, manifest, snapshotPath, "jms2c.db", 0o600); err != nil {
		return nil, err
	}
	// A missing auth.key is safe only when the snapshot has no TOTP rows. When
	// rows exist the key is required, otherwise restoring the archive would
	// leave every enrolled user unable to complete a second factor.
	hasTOTP, err := snapshotHasTOTPRows(ctx, snapshotPath)
	if err != nil {
		return nil, err
	}
	if err := addFile(zw, manifest, filepath.Join(opts.DataDir, "link.key"), "link.key", 0o600); err != nil {
		return nil, err
	}
	// privacy.key is a v0.5 legacy key. It is archived when present but its
	// absence never fails a backup.
	if err := addOptionalFile(zw, manifest, filepath.Join(opts.DataDir, "privacy.key"), "privacy.key", 0o600); err != nil {
		return nil, err
	}
	// auth.key encrypts TOTP secrets and hashes recovery codes. It is optional
	// when no TOTP rows exist; otherwise the backup must fail clearly.
	authKeyPath := filepath.Join(opts.DataDir, "auth.key")
	if err := addOptionalFile(zw, manifest, authKeyPath, "auth.key", 0o600); err != nil {
		return nil, err
	}
	if _, ok := manifest.Files["auth.key"]; !ok && hasTOTP {
		return nil, errors.New("backup: data/auth.key is missing but the database contains user_totp rows; restore the key from a backup or reset 2FA before backing up")
	}
	if err := addFile(zw, manifest, opts.ConfigPath, "config.yaml", 0o600); err != nil {
		return nil, err
	}

	objects, err := artifactObjectInventory(ctx, snapshotPath, opts.ArtifactStore)
	if err != nil {
		return nil, err
	}
	manifest.ArtifactObjects = objects
	// Local objects are archived even in S3 mode: a mixed deployment can still
	// hold objects from before the migration. The S3 side is inventory-only
	// unless --artifacts copy was requested.
	if err := addLocalArtifacts(zw, manifest, opts.DataDir); err != nil {
		return nil, err
	}
	if opts.ArtifactStore != nil && opts.ArtifactsCopy {
		for _, object := range objects {
			if object.StorageRef != nil && object.StorageRef.Backend == "local" {
				continue
			}
			if err := addStoreObject(ctx, zw, manifest, opts.ArtifactStore, object); err != nil {
				return nil, err
			}
		}
	}
	// Audit bodies may contain node credentials, so they travel with the same
	// archive as the database and keys, always with 0600 metadata. The manifest
	// records only counts and total bytes to keep it small. Both the legacy
	// audit-blobs directory and the R3 audit-details directory are archived.
	manifest.AuditDetails, err = addAuditDirectory(zw, opts.DataDir, auditDetailsDirName, manifest.CreatedAt)
	if err != nil {
		return nil, err
	}
	manifest.AuditBlobs, err = addAuditDirectory(zw, opts.DataDir, auditBlobsDirName, manifest.CreatedAt)
	if err != nil {
		return nil, err
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("backup: manifest: %w", err)
	}
	manifestHeader := &zip.FileHeader{Name: manifestName, Method: zip.Deflate}
	manifestHeader.SetMode(0o600)
	entry, err := zw.CreateHeader(manifestHeader)
	if err != nil {
		return nil, fmt.Errorf("backup: manifest entry: %w", err)
	}
	if _, err := entry.Write(manifestBytes); err != nil {
		return nil, fmt.Errorf("backup: write manifest: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("backup: close archive: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, fmt.Errorf("backup: sync archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("backup: close archive file: %w", err)
	}
	if err := os.Remove(opts.OutPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("backup: replace output: %w", err)
	}
	if err := os.Rename(tmpPath, opts.OutPath); err != nil {
		return nil, fmt.Errorf("backup: rename output: %w", err)
	}
	if err := os.Chmod(opts.OutPath, 0o600); err != nil {
		return nil, fmt.Errorf("backup: chmod output: %w", err)
	}
	return manifest, nil
}

// snapshotHasTOTPRows reports whether the consistent snapshot contains any
// user_totp row. The snapshot is opened instead of the live database so the
// backup never runs migrations against the running deployment.
func snapshotHasTOTPRows(ctx context.Context, snapshotPath string) (bool, error) {
	st, err := store.Open(snapshotPath)
	if err != nil {
		return false, fmt.Errorf("backup: inspect database snapshot: %w", err)
	}
	defer func() { _ = st.Close() }()
	has, err := st.TOTP().HasAny(ctx)
	if err != nil {
		return false, fmt.Errorf("backup: check user_totp rows: %w", err)
	}
	return has, nil
}

// addOptionalFile archives source when it exists and does nothing when it does
// not. Other stat errors still fail the backup.
func addOptionalFile(zw *zip.Writer, manifest *Manifest, source, name string, mode os.FileMode) error {
	if _, err := os.Stat(source); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("backup: %s: %w", name, err)
	}
	return addFile(zw, manifest, source, name, mode)
}

// artifactObjectInventory reads artifact_versions from the consistent snapshot,
// never from the live database, so a backup does not run migrations against the
// running deployment. It returns a sorted, de-duplicated storage_ref list and
// never opens object contents.
func artifactObjectInventory(ctx context.Context, dbPath string, st artifact.Store) ([]ArtifactObject, error) {
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("backup: open database for artifact inventory: %w", err)
	}
	defer db.Close()
	records, err := db.ListArtifactVersionRecords(ctx)
	if err != nil {
		return nil, fmt.Errorf("backup: list artifact versions: %w", err)
	}
	seen := make(map[string]struct{}, len(records))
	objects := make([]ArtifactObject, 0, len(records))
	contentTypes := make(map[int64]string)
	for _, rec := range records {
		backend := rec.StorageBackend
		if backend == "" {
			backend = "local"
		}
		key := rec.StorageKey
		if key == "" {
			key = rec.SHA256
		}
		if key == "" {
			continue
		}
		ref := rec.StorageRef
		if ref == nil || ref.Key == "" || ref.Backend == "" {
			refKey := "artifacts/" + key
			if backend == "s3" {
				if builder, ok := st.(interface{ RefKey(string) string }); ok {
					refKey = builder.RefKey(key)
				}
			}
			ref = &store.StorageRef{
				Backend: backend,
				Key:     refKey,
				SHA256:  rec.SHA256,
				Size:    rec.Size,
			}
		}
		identity := ref.Backend + "|" + ref.Key
		if _, ok := seen[identity]; ok {
			continue
		}
		seen[identity] = struct{}{}
		contentType, seenType := contentTypes[rec.ArtifactID]
		if !seenType {
			if artifact, getErr := db.Artifacts().GetByID(ctx, rec.ArtifactID); getErr == nil {
				contentType = artifact.ContentType
			}
			contentTypes[rec.ArtifactID] = contentType
		}
		if ref.ContentType == "" {
			ref.ContentType = contentType
		}
		objects = append(objects, ArtifactObject{
			Key:            key,
			SHA256:         rec.SHA256,
			Size:           rec.Size,
			StorageBackend: backend,
			StorageRef:     ref,
			ContentType:    contentType,
		})
	}
	sort.Slice(objects, func(i, j int) bool {
		if objects[i].StorageBackend != objects[j].StorageBackend {
			return objects[i].StorageBackend < objects[j].StorageBackend
		}
		return objects[i].Key < objects[j].Key
	})
	return objects, nil
}

// addStoreObject streams one object into the archive, verifies its size and
// sha256 against the version metadata, and records the archive checksum.
func addStoreObject(ctx context.Context, zw *zip.Writer, manifest *Manifest, st artifact.Store, object ArtifactObject) error {
	objectKey := object.Key
	if object.StorageRef != nil && object.StorageRef.Key != "" {
		objectKey = object.StorageRef.Key
	}
	r, err := st.Open(ctx, objectKey, -1, -1)
	if err != nil && errors.Is(err, artifact.ErrNotFound) && object.Key != "" && object.Key != objectKey {
		// A pre-R3 inventory row has no storage_ref; the object may live under
		// the legacy bare key in the configured store.
		objectKey = object.Key
		r, err = st.Open(ctx, objectKey, -1, -1)
	}
	if err != nil {
		return fmt.Errorf("backup: open artifact object %s: %w", objectKey, err)
	}
	defer r.Close()
	name := "artifacts/" + path.Base(objectKey)
	if _, exists := manifest.Files[name]; exists {
		// Two backends may hold byte-identical objects. One archive entry is
		// enough; the manifest still lists both references.
		return nil
	}
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(0o600)
	entry, err := zw.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("backup: create %s: %w", name, err)
	}
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(entry, h), r)
	if err != nil {
		return fmt.Errorf("backup: copy artifact object %s: %w", object.Key, err)
	}
	if written != object.Size {
		return fmt.Errorf("backup: artifact object %s size mismatch: got %d, want %d", object.Key, written, object.Size)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if object.SHA256 != "" && !strings.EqualFold(sum, object.SHA256) {
		return fmt.Errorf("backup: artifact object %s sha256 mismatch: got %s, want %s", object.Key, sum, object.SHA256)
	}
	manifest.Files[name] = sum
	return nil
}

func addFile(zw *zip.Writer, manifest *Manifest, source, name string, mode os.FileMode) error {
	sum, err := addFileEntry(zw, source, name, mode)
	if err != nil {
		return err
	}
	manifest.Files[name] = sum
	return nil
}

func addFileEntry(zw *zip.Writer, source, name string, mode os.FileMode) (string, error) {
	f, err := os.Open(source)
	if err != nil {
		return "", fmt.Errorf("backup: open %s: %w", source, err)
	}
	defer f.Close()
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(mode)
	entry, err := zw.CreateHeader(header)
	if err != nil {
		return "", fmt.Errorf("backup: create %s: %w", name, err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(entry, h), f); err != nil {
		return "", fmt.Errorf("backup: write %s: %w", name, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// addLocalArtifacts archives every file under <data.dir>/artifacts. In S3 mode
// these are the local objects left from an earlier backend or a mixed set of
// with every backup.
func addLocalArtifacts(zw *zip.Writer, manifest *Manifest, dataDir string) error {
	artifactsDir := filepath.Join(dataDir, "artifacts")
	files, err := listFiles(artifactsDir)
	if err != nil {
		return err
	}
	for _, file := range files {
		rel, err := filepath.Rel(artifactsDir, file)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(filepath.Join("artifacts", rel))
		if _, exists := manifest.Files[name]; exists {
			continue
		}
		if err := addFile(zw, manifest, file, name, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// addAuditDirectory archives one audit body directory (audit-details or the
// legacy audit-blobs). Entry names keep the directory prefix so a restore can
// place them back under <data.dir>; the manifest records counts only.
func addAuditDirectory(zw *zip.Writer, dataDir, dirName string, generatedAt int64) (*AuditBlobStats, error) {
	dir := filepath.Join(dataDir, dirName)
	info, statErr := os.Stat(dir)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: stat %s: %w", dirName, statErr)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("backup: %s is not a directory", dirName)
	}
	files, err := listFiles(dir)
	if err != nil {
		return nil, err
	}
	stats := &AuditBlobStats{GeneratedAt: generatedAt}
	for _, file := range files {
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return nil, err
		}
		fileInfo, err := os.Stat(file)
		if err != nil {
			return nil, fmt.Errorf("backup: stat audit object %s: %w", file, err)
		}
		name := filepath.ToSlash(filepath.Join(dirName, rel))
		if _, err := addFileEntry(zw, file, name, 0o600); err != nil {
			return nil, err
		}
		stats.Files++
		stats.Bytes += fileInfo.Size()
	}
	return stats, nil
}

func listFiles(root string) ([]string, error) {
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var files []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("backup: list %s: %w", root, err)
	}
	sort.Strings(files)
	return files, nil
}

// samePath reports whether a and b refer to the same filesystem path. It
// compares cleaned absolute paths and, when both exist, falls back to
// os.SameFile so hard links and case-insensitive filesystems are covered.
func samePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA != nil || errB != nil {
		return false
	}
	return os.SameFile(infoA, infoB)
}
