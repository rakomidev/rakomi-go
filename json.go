package rakomi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxDepth is the deepest nesting of arrays and objects a document may have.
const maxDepth = 127

// errSurrogate and errDepth refuse what encoding/json would accept: it reads an unpaired surrogate escape as U+FFFD,
// which makes different strings equal.
var (
	errSurrogate = errors.New("it holds an escape of an unpaired UTF-16 surrogate")
	errDepth     = errors.New("it nests more than 127 levels deep")
	errNotObject = errors.New("it is not a JSON object")
	errNotUTF8   = errors.New("it is not UTF-8")
)

// parseObject reads a document that is one JSON object in UTF-8. Names are compared exactly and the last of repeated
// ones counts. With numbers, a number stays the json.Number it was written as; otherwise it is a float64.
func parseObject(data []byte, numbers bool) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errNotUTF8
	}
	if err := scan(data); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if numbers {
		decoder.UseNumber()
	}
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, errNotObject
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errNotObject
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errNotObject
	}
	return object, nil
}

// startsAsObject reports whether the first character that is not JSON whitespace is a brace.
func startsAsObject(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("{"))
}

// scan finds nesting deeper than maxDepth and escapes of unpaired surrogates, however far the text is valid JSON.
func scan(data []byte) error {
	unit := func(at int) (uint64, bool) {
		if at+6 > len(data) || data[at] != '\\' || data[at+1] != 'u' {
			return 0, false
		}
		value, err := strconv.ParseUint(string(data[at+2:at+6]), 16, 16)
		return value, err == nil
	}
	depth, inString := 0, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case inString && c == '"':
			inString = false
		case inString && c == '\\':
			first, ok := unit(i)
			if !ok {
				i++
				continue
			}
			i += 5
			if first < 0xD800 || first > 0xDFFF {
				continue
			}
			second, ok := unit(i + 1)
			if first > 0xDBFF || !ok || second < 0xDC00 || second > 0xDFFF {
				return errSurrogate
			}
			i += 6
		case inString:
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			if depth++; depth > maxDepth {
				return errDepth
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return nil
}

// text is a member that is a non-empty string, "" for anything else.
func text(object map[string]any, name string) string {
	value, _ := object[name].(string)
	return value
}

// decodeBase64URL reads base64url without padding. One value has one spelling: padding, non-zero unused bits and the
// line breaks encoding/base64 skips are refused.
func decodeBase64URL(value string) ([]byte, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, base64.CorruptInputError(0)
	}
	return base64.RawURLEncoding.Strict().DecodeString(value)
}
