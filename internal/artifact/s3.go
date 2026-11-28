package artifact

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"jms2c/internal/secretfile"
)

// S3Options configures an S3-compatible object store. Credential fields hold
// source names (environment variables or file paths) only; resolved secret
// values never leave this package through logs or error strings.
type S3Options struct {
	Endpoint  string
	Region    string
	Bucket    string
	Prefix    string
	PathStyle bool

	AccessKeyEnv    string
	SecretKeyEnv    string
	SessionTokenEnv string
	AccessKeyFile   string
	SecretKeyFile   string

	AllowInsecureEndpoint bool
	Timeout               time.Duration
}

// S3Store stores objects in an S3-compatible bucket under
// <prefix>/artifacts/<storage_key>.
type S3Store struct {
	client  *minio.Client
	bucket  string
	prefix  string
	access  string
	secret  string
	timeout time.Duration
}

// NewS3Store resolves credentials and creates the MinIO client. Errors name
// the environment variable or file that is missing but never print a
// credential value.
func NewS3Store(opts S3Options) (*S3Store, error) {
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		return nil, errors.New("storage.s3.endpoint is required")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return nil, errors.New("storage.s3.endpoint must be an absolute URL")
	}
	if parsed.User != nil {
		return nil, errors.New("storage.s3.endpoint must not contain user information")
	}
	var secure bool
	switch parsed.Scheme {
	case "https":
		secure = true
	case "http":
		if !opts.AllowInsecureEndpoint {
			return nil, errors.New("storage.s3.endpoint must use https:// unless allow_insecure_endpoint is true")
		}
	default:
		return nil, errors.New("storage.s3.endpoint must use http:// or https://")
	}
	bucket := strings.TrimSpace(opts.Bucket)
	if bucket == "" {
		return nil, errors.New("storage.s3.bucket is required")
	}
	if err := validatePrefix(opts.Prefix); err != nil {
		return nil, err
	}

	access, err := readCredential(opts.AccessKeyEnv, opts.AccessKeyFile, "access key")
	if err != nil {
		return nil, err
	}
	secret, err := readCredential(opts.SecretKeyEnv, opts.SecretKeyFile, "secret key")
	if err != nil {
		return nil, err
	}
	var sessionToken string
	if env := strings.TrimSpace(opts.SessionTokenEnv); env != "" {
		sessionToken = strings.TrimSpace(os.Getenv(env))
		if sessionToken == "" {
			return nil, fmt.Errorf("storage.s3.session_token_env %s is not set or empty", env)
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if timeout > 0 {
		transport.ResponseHeaderTimeout = timeout
	}

	lookup := minio.BucketLookupAuto
	if opts.PathStyle {
		lookup = minio.BucketLookupPath
	}
	region := strings.TrimSpace(opts.Region)
	if region == "" {
		region = "us-east-1"
	}
	client, err := minio.New(parsed.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(access, secret, sessionToken),
		Secure:       secure,
		Region:       region,
		BucketLookup: lookup,
		Transport:    transport,
	})
	if err != nil {
		return nil, fmt.Errorf("storage.s3 client: %w", err)
	}
	return &S3Store{
		client:  client,
		bucket:  bucket,
		prefix:  strings.Trim(opts.Prefix, "/"),
		access:  access,
		secret:  secret,
		timeout: timeout,
	}, nil
}

// Name implements Store.
func (s *S3Store) Name() string { return "s3" }

// Health checks that the bucket is reachable with the configured credentials.
func (s *S3Store) Health(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	ok, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return s.mapError(err)
	}
	if !ok {
		return fmt.Errorf("%w: bucket is not accessible", ErrUnavailable)
	}
	return nil
}

// RefKey returns the storage_ref key for one content hash. The bucket comes
// from configuration and is deliberately absent from the reference.
func (s *S3Store) RefKey(sha string) string {
	return path.Join(s.prefix, "artifacts", sha)
}

// objectKey maps a Store key to the bucket object key. The current prefix is
// always applied; a storage_ref written under an older prefix still reads from
func (s *S3Store) objectKey(key string) (string, error) {
	parsed, err := parseObjectKey(key)
	if err != nil {
		return "", err
	}
	if parsed.Legacy {
		return path.Join(s.prefix, "artifacts", parsed.Name), nil
	}
	return path.Join(s.prefix, parsed.Class, parsed.Name), nil
}

// Put implements Store. It performs a single atomic PUT (multipart uploads are
// disabled because artifacts are capped at 10 MB) and skips the upload when an
// object of the same size already exists.
func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (Info, error) {
	if r == nil {
		return Info{}, errors.New("artifact store: nil reader")
	}
	objectKey, err := s.objectKey(key)
	if err != nil {
		return Info{}, err
	}
	if info, err := s.Stat(ctx, key); err == nil {
		if info.Size == size {
			return info, nil
		}
	} else if !errors.Is(err, ErrNotFound) {
		return Info{}, err
	}
	if size < 0 {
		buf, readErr := io.ReadAll(r)
		if readErr != nil {
			return Info{}, fmt.Errorf("read artifact: %w", readErr)
		}
		r = bytes.NewReader(buf)
		size = int64(len(buf))
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	putOpts := minio.PutObjectOptions{
		ContentType:      contentType,
		SendContentMd5:   true,
		DisableMultipart: true,
	}
	if _, err := s.client.PutObject(ctx, s.bucket, objectKey, r, size, putOpts); err != nil {
		return Info{}, s.mapError(err)
	}
	return Info{Key: key, Size: size, ContentType: contentType, ModTime: time.Now()}, nil
}

// Stat implements Store.
func (s *S3Store) Stat(ctx context.Context, key string) (Info, error) {
	objectKey, err := s.objectKey(key)
	if err != nil {
		return Info{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	info, err := s.client.StatObject(ctx, s.bucket, objectKey, minio.StatObjectOptions{})
	if err != nil {
		return Info{}, s.mapError(err)
	}
	return Info{
		Key:         key,
		Size:        info.Size,
		ContentType: info.ContentType,
		ModTime:     info.LastModified,
	}, nil
}

// Open implements Store with a ranged GET. MinIO's GetObject is lazy, so Open
// performs the first one-byte read here to surface 404/503 as ErrNotFound or
// ErrUnavailable before the caller starts writing a response.
func (s *S3Store) Open(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	objectKey, err := s.objectKey(key)
	if err != nil {
		return nil, err
	}
	if offset < 0 {
		offset = 0
	}
	if length < 0 && offset == 0 {
		// Full object: no Range header.
		return s.openWithRange(ctx, key, objectKey, minio.GetObjectOptions{})
	}
	if length == 0 {
		// Nothing to read; still map a missing object correctly.
		if _, err := s.Stat(ctx, key); err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	opts := minio.GetObjectOptions{}
	if length < 0 {
		if err := opts.SetRange(offset, 0); err != nil {
			return nil, err
		}
	} else if err := opts.SetRange(offset, offset+length-1); err != nil {
		return nil, err
	}
	return s.openWithRange(ctx, key, objectKey, opts)
}

func (s *S3Store) openWithRange(ctx context.Context, key, objectKey string, opts minio.GetObjectOptions) (io.ReadCloser, error) {
	readCtx, cancel := context.WithTimeout(ctx, s.timeout)
	obj, err := s.client.GetObject(readCtx, s.bucket, objectKey, opts)
	if err != nil {
		cancel()
		return nil, s.mapError(err)
	}
	var first [1]byte
	n, readErr := obj.Read(first[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		_ = obj.Close()
		cancel()
		return nil, s.mapError(readErr)
	}
	return &prefixedReadCloser{
		first:  first[:n],
		eof:    errors.Is(readErr, io.EOF) && n == 0,
		rest:   obj,
		cancel: cancel,
	}, nil
}

// Delete implements Store. S3 DELETE is idempotent, so a missing key is not an
// error.
func (s *S3Store) Delete(ctx context.Context, key string) error {
	objectKey, err := s.objectKey(key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := s.client.RemoveObject(ctx, s.bucket, objectKey, minio.RemoveObjectOptions{}); err != nil {
		return s.mapError(err)
	}
	return nil
}

// mapError converts MinIO/S3 failures into ErrNotFound or ErrUnavailable and
// strips credential values from any message that escapes.
func (s *S3Store) mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnavailable) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: request canceled", ErrUnavailable)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: request timed out", ErrUnavailable)
	}
	response := minio.ToErrorResponse(err)
	switch response.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%w: object does not exist", ErrNotFound)
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return fmt.Errorf("%w: %s", ErrUnavailable, s.redact(response.Code))
	}
	switch response.Code {
	case "NoSuchKey", "NotFound", "NoSuchObject":
		return fmt.Errorf("%w: object does not exist", ErrNotFound)
	case "NoSuchBucket", "AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch":
		return fmt.Errorf("%w: %s", ErrUnavailable, s.redact(response.Code))
	}
	message := s.redact(err.Error())
	if response.Code != "" {
		message = s.redact(response.Code)
	}
	return fmt.Errorf("%w: %s", ErrUnavailable, message)
}

func (s *S3Store) redact(message string) string {
	if s.secret != "" {
		message = strings.ReplaceAll(message, s.secret, "[redacted]")
	}
	if s.access != "" {
		message = strings.ReplaceAll(message, s.access, "[redacted]")
	}
	return message
}

func readCredential(envName, fileName, label string) (string, error) {
	envName = strings.TrimSpace(envName)
	fileName = strings.TrimSpace(fileName)
	switch {
	case envName == "" && fileName == "":
		return "", fmt.Errorf("storage.s3: %s source is required (environment variable or file)", label)
	case envName != "" && fileName != "":
		return "", fmt.Errorf("storage.s3: %s must come from either an environment variable or a file, not both", label)
	}
	if envName != "" {
		value := strings.TrimSpace(os.Getenv(envName))
		if value == "" {
			return "", fmt.Errorf("storage.s3: environment variable %s for %s is not set or empty", envName, label)
		}
		return value, nil
	}
	value, err := secretfile.ReadTrimmed(fileName)
	if err != nil {
		return "", fmt.Errorf("storage.s3: read %s file: %w", label, err)
	}
	if value == "" {
		return "", fmt.Errorf("storage.s3: %s file is empty", label)
	}
	return value, nil
}

type prefixedReadCloser struct {
	first  []byte
	eof    bool
	rest   io.ReadCloser
	cancel context.CancelFunc
}

func (r *prefixedReadCloser) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	if r.eof {
		return 0, io.EOF
	}
	n, err := r.rest.Read(p)
	if errors.Is(err, io.EOF) {
		r.eof = true
	}
	return n, err
}

func (r *prefixedReadCloser) Close() error {
	err := r.rest.Close()
	if r.cancel != nil {
		r.cancel()
	}
	return err
}
