package mcp

import (
	"reflect"
	"regexp"
	"strings"
	"unicode"
)

// maxText caps every string a tool returns, in runes.
const maxText = 1500

var (
	urlUserinfo = regexp.MustCompile(`://[^/\s"'<>]*@`)
	authHeader  = regexp.MustCompile(`(?i)\b((?:authorization|x-registry-auth)(?:\\?["']?\s*=\s*|\\?["']?:(?:\s+|\\?["']))\\?["']?)[^\s"',;]+(?:\s+[^\s"',;]+)?`)
	authScheme  = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	// A colon needs a space or quote after it, or the tag of an image called
	// ".../token:1.2" would be masked. "signature:" opens the trust gate's own
	// reasons, so that name counts only in a query string.
	secretPair = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:token|password|passwd|secret|api[_-]?key))(["']?\s*=\s*["']?|\\?["']?:(?:\s+\\?["']?|\\?["']))[^\s"'&,;]+`)
	signature  = regexp.MustCompile(`(?i)\b([a-z0-9_-]*signature=)[^\s"'&,;]+`)
	knownToken = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|glpat-|dckr_pat_|xox[abeprs]-|AKIA)[A-Za-z0-9_-]{8,}`)
	slackHook  = regexp.MustCompile(`(hooks\.slack\.com/)[^\s"'<>]+`)
	// Two or more components, so a "/name" container is left alone.
	filePath = regexp.MustCompile(`(^|[\s"'\x60(\[<=:;|,])(?:/[\w.@+-]+){2,}/?`)
)

// cleanText makes one string fit for an agent. Container names, image
// references, error texts and rationales can carry text that a publisher or a
// registry wrote, so control and invisible formatting characters are removed
// (they can hide instructions from a person reviewing the transcript). Common
// forms of credentials, and file paths on the host, are masked in case an
// error quoted one.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r), unicode.Is(unicode.Variation_Selector, r):
			return -1
		}
		return r
	}, s)
	s = urlUserinfo.ReplaceAllString(s, "://***@")
	s = authHeader.ReplaceAllString(s, "$1***")
	s = authScheme.ReplaceAllString(s, "$1 ***")
	s = secretPair.ReplaceAllString(s, "$1$2***")
	s = signature.ReplaceAllString(s, "$1***")
	s = knownToken.ReplaceAllString(s, "***")
	s = slackHook.ReplaceAllString(s, "$1***")
	s = filePath.ReplaceAllString(s, "$1[path]")
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText]) + " [truncated]"
	}
	return s
}

// cleanAll applies cleanText to every string reachable from v, which must be a
// pointer to a freshly built result struct. Doing it in one place, on the way
// out, means a tool cannot forget a field. What v points to through pointers
// and slices is copied first: a dry-run result is shared between requests.
func cleanAll(v any) {
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Pointer && !rv.IsNil() {
		cleanValue(rv.Elem())
	}
}

func cleanValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		c := reflect.New(v.Type().Elem())
		c.Elem().Set(v.Elem())
		cleanValue(c.Elem())
		v.Set(c)
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(c, v)
		for i := range c.Len() {
			cleanValue(c.Index(i))
		}
		v.Set(c)
	case reflect.Struct:
		for i := range v.NumField() {
			// An embedded struct of an unexported type still promotes its
			// exported fields into the JSON.
			if f := v.Type().Field(i); f.IsExported() || f.Anonymous {
				cleanValue(v.Field(i))
			}
		}
	case reflect.String:
		v.SetString(cleanText(v.String()))
	}
}
