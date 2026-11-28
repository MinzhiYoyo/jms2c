package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// §5.2. length is the number of bytes to send, not the inclusive end offset.
type downloadByteRange struct {
	start  int64
	length int64
}

type downloadRangeDecision struct {
	r             downloadByteRange
	partial       bool
	unsatisfiable bool
}

// parseSingleRange parses a single "bytes=" range. Multi-range requests are
// deliberately ignored and the caller returns the full 200 response. Malformed
// or non-overlapping ranges return unsatisfiable (416), matching ServeContent.
// Empty objects ignore Range and return 200.
func parseSingleRange(header string, size int64) downloadRangeDecision {
	value := strings.TrimSpace(header)
	if value == "" || size <= 0 {
		return downloadRangeDecision{}
	}
	if !strings.HasPrefix(value, "bytes=") {
		return downloadRangeDecision{}
	}
	spec := strings.TrimSpace(strings.TrimPrefix(value, "bytes="))
	if spec == "" || strings.Contains(spec, ",") {
		// Multi-range: ignore, do not attempt multipart/byteranges.
		return downloadRangeDecision{}
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return downloadRangeDecision{unsatisfiable: true}
	}
	startText := strings.TrimSpace(spec[:dash])
	endText := strings.TrimSpace(spec[dash+1:])
	if startText == "" && endText == "" {
		return downloadRangeDecision{unsatisfiable: true}
	}

	if startText == "" {
		// Suffix range: the last N bytes.
		n, err := strconv.ParseInt(endText, 10, 64)
		if err != nil || n < 0 {
			return downloadRangeDecision{unsatisfiable: true}
		}
		if n == 0 {
			return downloadRangeDecision{unsatisfiable: true}
		}
		if n > size {
			n = size
		}
		return downloadRangeDecision{
			r:       downloadByteRange{start: size - n, length: n},
			partial: true,
		}
	}

	start, err := strconv.ParseInt(startText, 10, 64)
	if err != nil || start < 0 {
		return downloadRangeDecision{unsatisfiable: true}
	}
	if start >= size {
		return downloadRangeDecision{unsatisfiable: true}
	}
	if endText == "" {
		return downloadRangeDecision{
			r:       downloadByteRange{start: start, length: size - start},
			partial: true,
		}
	}
	end, err := strconv.ParseInt(endText, 10, 64)
	if err != nil || end < 0 || end < start {
		return downloadRangeDecision{unsatisfiable: true}
	}
	if end >= size {
		end = size - 1
	}
	return downloadRangeDecision{
		r:       downloadByteRange{start: start, length: end - start + 1},
		partial: true,
	}
}

// ifNoneMatchMatches implements the strong/weak comparison used by
// If-None-Match. "W/" prefixes are ignored because the comparison is weak.
func ifNoneMatchMatches(header, etag string) bool {
	value := strings.TrimSpace(header)
	if value == "" {
		return false
	}
	if value == "*" {
		return true
	}
	for _, part := range strings.Split(value, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "" {
			continue
		}
		candidate = strings.TrimPrefix(candidate, "W/")
		if candidate == etag {
			return true
		}
	}
	return false
}

// downloadNotModified evaluates If-None-Match first and If-Modified-Since only
// when If-None-Match is absent, as required by RFC 9110.
func downloadNotModified(r *http.Request, etag string, modtime time.Time) bool {
	if header := r.Header.Get("If-None-Match"); strings.TrimSpace(header) != "" {
		return ifNoneMatchMatches(header, etag)
	}
	if header := r.Header.Get("If-Modified-Since"); strings.TrimSpace(header) != "" {
		if when, err := http.ParseTime(header); err == nil {
			return !modtime.Truncate(time.Second).After(when)
		}
	}
	return false
}

// ifRangeAllows reports whether a Range header may be honored. A weak ETag is
// never a valid If-Range validator; dates must not precede the modification
// time.
func ifRangeAllows(r *http.Request, etag string, modtime time.Time) bool {
	header := strings.TrimSpace(r.Header.Get("If-Range"))
	if header == "" {
		return true
	}
	if strings.HasPrefix(header, "W/") {
		return false
	}
	if strings.HasPrefix(header, `"`) {
		return header == etag
	}
	when, err := http.ParseTime(header)
	if err != nil {
		return false
	}
	return !modtime.Truncate(time.Second).After(when)
}

func contentRangeHeader(start, length, size int64) string {
	return fmt.Sprintf("bytes %d-%d/%d", start, start+length-1, size)
}

func unsatisfiedRangeHeader(size int64) string {
	return fmt.Sprintf("bytes */%d", size)
}
