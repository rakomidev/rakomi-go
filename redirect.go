package rakomi

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

var deniedSchemes = []string{
	"javascript", "data", "file", "blob", "about", "vbscript", "intent", "filesystem", "chrome", "ms-appx", "ms-appx-web",
}

var vendorNamespaces = []string{
	"apple", "com.apple", "microsoft", "com.microsoft", "windows", "com.windows", "google", "com.google", "android",
	"com.android", "chrome", "org.chromium", "mozilla", "org.mozilla",
}

var vendorPrefixes = []string{"ms-", "x-apple", "android-"}

// redirectShapeError is the reason a redirect_uri or post_logout_redirect_uri cannot be registered with Rakomi, "" when
// its shape can: https with a host; http only on a loopback host (RFC 8252, sections 7.3 and 8.3); or a private-use
// scheme in reverse-DNS form (RFC 8252, section 7.1); never a fragment (RFC 6749, section 3.1.2) or a "*". Whether the
// exact value is registered is decided by the server.
func redirectShapeError(uri string) string {
	const invalid = "is not a valid URL"
	switch {
	case uri == "":
		return "must be a non-empty string"
	case hasSpaceOrControl(uri):
		return invalid
	case strings.Contains(uri, "#"):
		return "must not carry a fragment"
	case strings.Contains(uri, "*"):
		return "must not carry a wildcard"
	}
	scheme, rest, found := strings.Cut(uri, ":")
	if !found || !isScheme(scheme) {
		return invalid
	}
	scheme = strings.ToLower(scheme)
	authority := ""
	if after, ok := strings.CutPrefix(rest, "//"); ok {
		end := strings.IndexAny(after, "/?")
		if end < 0 {
			end = len(after)
		}
		authority, rest = after[:end], after[end:]
	}
	if scheme == "http" || scheme == "https" {
		_, host, ok := splitURL(uri)
		if !ok {
			return invalid
		}
		if scheme == "http" && !isLoopback(host) {
			return "must use https (http only on 127.0.0.1, [::1] or localhost)"
		}
		return ""
	}
	if !strings.Contains(scheme, ".") {
		return "has a private-use scheme that is not a reverse-DNS name, e.g. com.example.app"
	}
	if slices.Contains(deniedSchemes, scheme) {
		return "has a scheme that is not allowed"
	}
	for _, namespace := range vendorNamespaces {
		if scheme == namespace || strings.HasPrefix(scheme, namespace+".") {
			return "has a scheme that belongs to an operating-system or browser vendor"
		}
	}
	for _, prefix := range vendorPrefixes {
		if strings.HasPrefix(scheme, prefix) {
			return "has a scheme that belongs to an operating-system or browser vendor"
		}
	}
	path, _, _ := strings.Cut(rest, "?")
	if authority == "" && (path == "" || path == "/") {
		return `must carry a host or a path beyond "/"`
	}
	return ""
}

func isScheme(scheme string) bool {
	for i, c := range []byte(scheme) {
		letter := c|0x20 >= 'a' && c|0x20 <= 'z'
		if !letter && (i == 0 || (c < '0' || c > '9') && c != '+' && c != '.' && c != '-') {
			return false
		}
	}
	return scheme != ""
}

func hasSpaceOrControl(value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// splitURL is the lower-case scheme and the host, brackets of an IPv6 address and port aside, of an absolute http or
// https URL without user information.
func splitURL(raw string) (scheme, host string, ok bool) {
	if hasSpaceOrControl(raw) {
		return "", "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" {
		return "", "", false
	}
	host = parsed.Hostname()
	if host == "" || strings.ContainsAny(parsed.Host, `@\`) {
		return "", "", false
	}
	if port := parsed.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return "", "", false
		}
	}
	return parsed.Scheme, host, true
}

// isLoopback reports whether plain http is accepted for host.
func isLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

// sameOrigin reports whether two URLs splitURL accepts have the same scheme, host and port.
func sameOrigin(a, b string) bool {
	origin := func(raw string) string {
		scheme, host, ok := splitURL(raw)
		if !ok {
			return ""
		}
		parsed, _ := url.Parse(raw)
		port, _ := strconv.Atoi(parsed.Port())
		if port == 0 {
			port = map[string]int{"http": 80, "https": 443}[scheme]
		}
		return scheme + "://" + strings.ToLower(host) + " " + strconv.Itoa(port)
	}
	first := origin(a)
	return first != "" && first == origin(b)
}
