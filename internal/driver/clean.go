package driver

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The usual escape codes, only so that no rests such as "[31m" stay behind. What makes the
// text harmless is that clean drops the escape character itself, in every case.
var escapeCode = regexp.MustCompile(`\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[ -/]*[0-Z\\^-~])`)

// clean makes text from the lab or from the AI harmless for a terminal. Only what can be seen
// is left, with line ends and tabs. So nothing can move the cursor, change a title, hide in an
// invisible character, or turn the direction of the text around.
func clean(text string) string {
	text = strings.ToValidUTF8(text, "?")
	text = escapeCode.ReplaceAllString(text, "")
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || unicode.IsPrint(r):
			return r
		case unicode.Is(unicode.Zs, r): // odd kinds of spaces
			return ' '
		}
		return -1
	}, text)
}

// shorten leaves out the middle, so that the text has at most so many bytes.
func shorten(text string, most int) string {
	if len(text) <= most {
		return text
	}
	half := (most - 100) / 2 // the line in the middle needs some of it
	start, end := half, len(text)-half
	for !utf8.RuneStart(text[start]) { // never cut a character in half
		start--
	}
	for !utf8.RuneStart(text[end]) {
		end++
	}
	return fmt.Sprintf("%s\n[range] %d bytes left out here\n%s", text[:start], end-start, text[end:])
}

// preview is the start of a text for the screen, with mark before each line after the first.
func preview(text string, most int, mark string) string {
	const width = 110
	lines := strings.Split(strings.TrimSpace(text), "\n")
	more := len(lines) - most
	if more > 0 {
		lines = lines[:most]
	}
	for i, line := range lines {
		if letters := []rune(line); len(letters) > width {
			lines[i] = string(letters[:width]) + "..."
		}
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf("... %d more lines", more))
	}
	return strings.Join(lines, "\n"+mark)
}
