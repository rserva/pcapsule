package hook

import (
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	// maxCWDSetEntries bounds the monotonic CWD set so a hostile command
	// cannot grow it without limit via repeated `cd` segments.
	maxCWDSetEntries = 64

	// maxBraceExpansions bounds brace expansion so tokens such as
	// `{a,b,c,d,e,f,g,h,i,j}{k,l,m,n,o,p,q,r,s,t}` cannot fan out.
	maxBraceExpansions = 64
)

// extractDollarParenPayloads returns every `$(` command substitution payload
// found in s, including payloads nested inside other payloads.
//
// Single-quoted regions are opaque (no substitution happens there). Double
// quoted regions are still scanned because POSIX performs command
// substitution inside them, while honoring `\"` escapes. Unquoted backslashes
// escape the following rune.
func extractDollarParenPayloads(s string) []string {
	var payloads []string
	collectDollarParenPayloads([]rune(s), &payloads)
	return payloads
}

// collectDollarParenPayloadsChecked is like extractDollarParenPayloads but also
// reports whether any nested substitution scan exceeded the recursion limit.
func collectDollarParenPayloadsChecked(s string) ([]string, bool) {
	return collectDollarParenPayloadsCheckedMode(s, runtime.GOOS != "windows")
}

// collectDollarParenPayloadsCheckedMode is like collectDollarParenPayloadsChecked
// but lets the caller choose whether POSIX backslash escapes are honoured.
func collectDollarParenPayloadsCheckedMode(s string, posixEscapes bool) ([]string, bool) {
	var payloads []string
	overflow := collectDollarParenPayloadsStateMode([]rune(s), &payloads, false, posixEscapes)
	if posixEscapes && strings.Contains(s, "$(") && (strings.Contains(s, "@'") || strings.Contains(s, `@"`)) {
		var psPayloads []string
		if collectDollarParenPayloadsStateMode([]rune(s), &psPayloads, false, false) {
			overflow = true
		}
		for _, p := range psPayloads {
			dup := false
			for _, q := range payloads {
				if q == p {
					dup = true
					break
				}
			}
			if !dup {
				payloads = append(payloads, p)
			}
		}
	}
	return payloads, overflow
}

// collectDollarParenPayloads walks runes tracking single/double quote state and
// appends every balanced `$(` payload (and its nested payloads) to out.
func collectDollarParenPayloads(runes []rune, out *[]string) {
	collectDollarParenPayloadsStateMode(runes, out, false, runtime.GOOS != "windows")
}

func collectDollarParenPayloadsState(runes []rune, out *[]string, initDouble bool) bool {
	return collectDollarParenPayloadsStateMode(runes, out, initDouble, true)
}

func collectDollarParenPayloadsStateMode(runes []rune, out *[]string, initDouble, posixEscapes bool) bool {
	memo := &subScanMemo{}
	inSingle := false
	inDouble := initDouble
	noSingle := initDouble
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if ch == '\'' {
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '`':
				if !posixEscapes {
					// PowerShell style: a backtick escapes the next character.
					if i+1 < len(runes) {
						i++
					}
					continue
				}
				if next, ok := skipBacktickSub(runes, i); ok {
					body := runes[i+1 : next-1]
					if runesContainsAny(body, "(") {
						cleaned := stripShellComments(unescapeBacktickPayload(string(body), true), func(string) bool { return true })
						if collectDollarParenPayloadsStateMode([]rune(cleaned), out, false, posixEscapes) {
							memo.overflow = true
						}
					}
					i = next - 1
				}
			case '\\':
				// Inside double quotes a backslash only escapes a double
				// quote, another backslash, a backtick, or a dollar sign;
				// any other character after a backslash is literal.
				if posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					i++
				}
			case '"':
				if !noSingle {
					if !posixEscapes && i+1 < len(runes) && runes[i+1] == '"' {
						i++
						continue
					}
					inDouble = false
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "(") {
						if collectDollarParenPayloadsStateMode(body, out, true, posixEscapes) {
							memo.overflow = true
						}
					}
					i = next - 1
					continue
				}
				if payload, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					*out = append(*out, payload)
					if collectDollarParenPayloadsStateMode([]rune(payload), out, false, posixEscapes) {
						memo.overflow = true
					}
					i = next - 1
				}
			}
			continue
		}

		switch ch {
		case '\\':
			if posixEscapes {
				i++
			}
		case '\'':
			if !noSingle {
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
					i++
					continue
				}
				inSingle = true
			}
		case '"':
			inDouble = true
		case '@':
			if !posixEscapes {
				if q, bodyStart, bodyEnd, endIdx, ok := psHereStringAt(runes, i); ok {
					if q == '"' {
						collectPSDoubleHereStringDollarParen(runes[bodyStart:bodyEnd], out, memo)
					}
					i = endIdx - 1
					continue
				}
			}
		case '`':
			if !posixEscapes {
				// PowerShell style: a backtick escapes the next character.
				if i+1 < len(runes) {
					i++
				}
				continue
			}
			if next, ok := skipBacktickSub(runes, i); ok {
				body := runes[i+1 : next-1]
				if runesContainsAny(body, "(") {
					cleaned := stripShellComments(unescapeBacktickPayload(string(body), false), func(string) bool { return true })
					if collectDollarParenPayloadsStateMode([]rune(cleaned), out, false, posixEscapes) {
						memo.overflow = true
					}
				}
				i = next - 1
			}
		case '$':
			if posixEscapes {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					i = endIdx - 1
					continue
				}
			}
			if noSingle {
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "(") {
						if collectDollarParenPayloadsStateMode(body, out, true, posixEscapes) {
							memo.overflow = true
						}
					}
					i = next - 1
					continue
				}
			} else if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				body := runes[i+2 : next-1]
				if runesContainsAny(body, "(") {
					if collectDollarParenPayloadsStateMode(body, out, false, posixEscapes) {
						memo.overflow = true
					}
				}
				i = next - 1
				continue
			}
			if payload, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
				*out = append(*out, payload)
				if collectDollarParenPayloadsStateMode([]rune(payload), out, false, posixEscapes) {
					memo.overflow = true
				}
				i = next - 1
			}
		}
	}
	return memo.overflow
}

func runesContainsAny(r []rune, chars string) bool {
	for _, ch := range r {
		if strings.ContainsRune(chars, ch) {
			return true
		}
	}
	return false
}

// skipAnsiCString reports whether runes[i] begins an ANSI-C quoted string
// `$'...'` and, when it does, returns the index just past the closing quote.
// Backslash escapes inside the string consume the following rune.
func skipAnsiCString(runes []rune, i int) (int, bool) {
	if i+1 >= len(runes) || runes[i] != '$' || runes[i+1] != '\'' {
		return i, false
	}
	for j := i + 2; j < len(runes); j++ {
		if runes[j] == '\\' {
			j++
			continue
		}
		if runes[j] == '\'' {
			return j + 1, true
		}
	}
	return i, false
}

// skipBacktickSub reports whether runes[i] begins a backtick command substitution and, when it does, returns the index just past the closing backtick.
func skipBacktickSub(runes []rune, i int) (int, bool) {
	if i >= len(runes) || runes[i] != '`' {
		return i, false
	}
	for j := i + 1; j < len(runes); j++ {
		if runes[j] == '\\' {
			j++
			continue
		}
		if runes[j] == '`' {
			return j + 1, true
		}
	}
	return i, false
}

type subScanMemo struct {
	failBrace []uint8
	failParen []uint8
	overflow  bool
}

func boolBit(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// skipDollarBrace reports whether runes[i] begins a ${...} substitution and, when it does, returns the index just past the closing brace.
func skipDollarBrace(runes []rune, i int) (int, bool) {
	return skipDollarBraceMode(runes, i, 0, false)
}

// skipDollarBraceInDouble reports whether runes[i] begins a ${...} substitution
// that is nested inside an outer double-quoted context, and, when it does,
// returns the index just past the closing brace.
func skipDollarBraceInDouble(runes []rune, i int) (int, bool) {
	return skipDollarBraceMode(runes, i, 0, true)
}

func skipDollarBraceMode(runes []rune, i int, recDepth int, outerDouble bool) (int, bool) {
	return skipDollarBraceMemo(runes, i, recDepth, outerDouble, nil)
}

func skipDollarBraceMemo(runes []rune, i int, recDepth int, outerDouble bool, memo *subScanMemo) (int, bool) {
	if recDepth > 16 {
		if memo != nil {
			memo.overflow = true
		}
		return i, false
	}
	if i+1 >= len(runes) || runes[i] != '$' || runes[i+1] != '{' {
		return i, false
	}
	if memo == nil {
		memo = &subScanMemo{}
	}
	k := (i << 1) | int(boolBit(outerDouble))
	if k < len(memo.failBrace) && memo.failBrace[k] > 0 && uint8(recDepth) >= memo.failBrace[k]-1 {
		return i, false
	}
	depth := 1
	inSingle := false
	inDouble := false
	for j := i + 2; j < len(runes); j++ {
		if inSingle {
			if runes[j] == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			if runes[j] == '\\' {
				if j+1 < len(runes) && (runes[j+1] == '"' || runes[j+1] == '\\' || runes[j+1] == '`' || runes[j+1] == '$' || runes[j+1] == '\n') {
					j++
				}
				continue
			}
			if runes[j] == '"' {
				inDouble = false
				continue
			}
			if runes[j] == '`' {
				if next, ok := skipBacktickSub(runes, j); ok {
					j = next - 1
					continue
				}
			}
			if runes[j] == '$' {
				if next, ok := skipDollarBraceMemo(runes, j, recDepth+1, outerDouble || inDouble, memo); ok {
					j = next - 1
					continue
				}
				if _, next, ok := dollarParenAtMemo(runes, j, recDepth+1, memo); ok {
					j = next - 1
					continue
				}
			}
			continue
		}

		if outerDouble {
			if runes[j] == '\\' {
				if j+1 < len(runes) && (runes[j+1] == '"' || runes[j+1] == '\\' || runes[j+1] == '`' || runes[j+1] == '$' || runes[j+1] == '\n') {
					j++
				}
				continue
			}
			if runes[j] == '"' {
				inDouble = true
				continue
			}
			if runes[j] == '`' {
				if next, ok := skipBacktickSub(runes, j); ok {
					j = next - 1
					continue
				}
			}
			if runes[j] == '$' {
				if next, ok := skipDollarBraceMemo(runes, j, recDepth+1, outerDouble || inDouble, memo); ok {
					j = next - 1
					continue
				}
				if _, next, ok := dollarParenAtMemo(runes, j, recDepth+1, memo); ok {
					j = next - 1
					continue
				}
			}
			if runes[j] == '{' {
				depth++
				continue
			}
			if runes[j] == '}' {
				depth--
				if depth == 0 {
					return j + 1, true
				}
				continue
			}
			continue
		}

		if runes[j] == '\\' {
			j++
			continue
		}
		if runes[j] == '\'' {
			inSingle = true
			continue
		}
		if runes[j] == '"' {
			inDouble = true
			continue
		}
		if runes[j] == '`' {
			if next, ok := skipBacktickSub(runes, j); ok {
				j = next - 1
				continue
			}
		}
		if runes[j] == '$' {
			if next, ok := skipAnsiCString(runes, j); ok {
				j = next - 1
				continue
			}
			if j+1 < len(runes) && runes[j+1] == '{' {
				depth++
				j++
				continue
			}
			if _, next, ok := dollarParenAtMemo(runes, j, recDepth+1, memo); ok {
				j = next - 1
				continue
			}
		}
		if runes[j] == '{' {
			depth++
			continue
		}
		if runes[j] == '}' {
			depth--
			if depth == 0 {
				return j + 1, true
			}
			continue
		}
	}
	if memo != nil {
		if need := len(runes) * 2; len(memo.failBrace) < need {
			memo.failBrace = make([]uint8, need)
		}
		if s := memo.failBrace[k]; s == 0 || uint8(recDepth) < s-1 {
			memo.failBrace[k] = uint8(recDepth + 1)
		}
	}
	return i, false
}

// dollarParenAt reports whether runes[i] begins a `$(` substitution and, when
// it does, returns the inner payload plus the index just past the matching
// closing paren. It delegates to balancedSubshellAt.
func dollarParenAt(runes []rune, i int) (string, int, bool) {
	return dollarParenAtMemo(runes, i, 0, nil)
}

func dollarParenAtMemo(runes []rune, i int, depth int, memo *subScanMemo) (string, int, bool) {
	return dollarParenAtMemoMode(runes, i, depth, memo, true)
}

// dollarParenAtMemoMode is dollarParenAtMemo with the escape semantics
// selected: posixEscapes selects POSIX backslash escaping, while false selects
// PowerShell style quote doubling.
func dollarParenAtMemoMode(runes []rune, i int, depth int, memo *subScanMemo, posixEscapes bool) (string, int, bool) {
	if i+1 >= len(runes) || runes[i] != '$' || runes[i+1] != '(' {
		return "", i, false
	}
	return balancedSubshellAtMemoMode(runes, i+1, depth, false, memo, posixEscapes)
}

// stripCommandSubstitutions strips $() and `...` command substitutions from s,
// preserving all other content including nested quotes and escapes.
func stripCommandSubstitutions(s string) string {
	result, _ := stripCommandSubstitutionsChecked(s)
	return result
}

// stripCommandSubstitutionsChecked is like stripCommandSubstitutions but also
// reports whether any nested substitution scan exceeded the recursion limit.
func stripCommandSubstitutionsChecked(s string) (string, bool) {
	return stripCommandSubstitutionsCheckedMode(s, runtime.GOOS != "windows")
}

// stripCommandSubstitutionsCheckedMode is like stripCommandSubstitutionsChecked
// but lets the caller choose whether POSIX backslash escapes are honoured.
func stripCommandSubstitutionsCheckedMode(s string, posixEscapes bool) (string, bool) {
	return stripCommandSubstitutionsStateMode([]rune(s), false, posixEscapes)
}

// stripCommandSubstitutionsState strips $() and `...` command substitutions from
// runes, preserving all other content including nested quotes and escapes.
// initDouble sets the initial double-quote state; when true, single quotes are
// treated as literal characters.
func stripCommandSubstitutionsState(runes []rune, initDouble bool) (string, bool) {
	return stripCommandSubstitutionsStateMode(runes, initDouble, true)
}

// stripCommandSubstitutionsStateMode is like stripCommandSubstitutionsState but
// lets the caller choose whether POSIX backslash escapes are honoured.
func stripCommandSubstitutionsStateMode(runes []rune, initDouble, posixEscapes bool) (string, bool) {
	memo := &subScanMemo{}
	noSingle := initDouble
	var out []rune
	inSingle := false
	inDouble := initDouble
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if ch == '\'' {
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
					out = append(out, ch, runes[i+1])
					i++
					continue
				}
				inSingle = false
			}
			out = append(out, ch)
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					out = append(out, ch, runes[i+1])
					i++
				} else {
					out = append(out, ch)
				}
			case '"':
				if !noSingle {
					if !posixEscapes && i+1 < len(runes) && runes[i+1] == '"' {
						out = append(out, ch, runes[i+1])
						i++
						continue
					}
					inDouble = false
				}
				out = append(out, ch)
			case '`':
				if !posixEscapes {
					// PowerShell style: a backtick escapes the next character.
					out = append(out, ch)
					if i+1 < len(runes) {
						out = append(out, runes[i+1])
						i++
					}
					continue
				}
				if next, ok := skipBacktickSub(runes, i); ok {
					i = next - 1
					continue
				}
				out = append(out, ch)
			case '$':
				if i+2 < len(runes) && runes[i+1] == '(' && runes[i+2] == '(' {
					out = append(out, ch)
				} else if _, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					i = next - 1
					continue
				} else if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "(`") {
						child, childOv := stripCommandSubstitutionsStateMode(body, true, posixEscapes)
						if childOv {
							memo.overflow = true
						}
						out = append(out, '$', '{')
						out = append(out, []rune(child)...)
						out = append(out, '}')
					} else {
						out = append(out, runes[i:next]...)
					}
					i = next - 1
					continue
				} else {
					out = append(out, ch)
				}
			default:
				out = append(out, ch)
			}
			continue
		}

		switch ch {
		case '\\':
			if posixEscapes && i+1 < len(runes) {
				out = append(out, ch, runes[i+1])
				i++
			} else {
				out = append(out, ch)
			}
		case '\'':
			if !noSingle {
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
					out = append(out, ch, runes[i+1])
					i++
					continue
				}
				inSingle = true
			}
			out = append(out, ch)
		case '"':
			inDouble = true
			out = append(out, ch)
		case '@':
			if !posixEscapes {
				if q, bodyStart, bodyEnd, endIdx, ok := psHereStringAt(runes, i); ok {
					if q == '\'' {
						out = append(out, []rune(string(runes[i:endIdx]))...)
					} else {
						out = append(out, []rune(string(runes[i:bodyStart]))...)
						out = append(out, []rune(stripPSDoubleHereStringDollarParen(runes[bodyStart:bodyEnd], memo))...)
						out = append(out, []rune(string(runes[bodyEnd:endIdx]))...)
					}
					i = endIdx - 1
					continue
				}
			}
			out = append(out, ch)
		case '$':
			if !noSingle {
				if posixEscapes {
					if endIdx, ok := skipAnsiCString(runes, i); ok {
						for k := i; k < endIdx; k++ {
							out = append(out, runes[k])
						}
						i = endIdx - 1
						continue
					}
				}
				if _, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					i = next - 1
					continue
				}
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, noSingle, memo); ok {
				body := runes[i+2 : next-1]
				if runesContainsAny(body, "(`") {
					child, childOv := stripCommandSubstitutionsStateMode(body, noSingle, posixEscapes)
					if childOv {
						memo.overflow = true
					}
					out = append(out, '$', '{')
					out = append(out, []rune(child)...)
					out = append(out, '}')
				} else {
					out = append(out, runes[i:next]...)
				}
				i = next - 1
				continue
			}
			out = append(out, ch)
		case '`':
			if !posixEscapes {
				// PowerShell style: a backtick escapes the next character.
				out = append(out, ch)
				if i+1 < len(runes) {
					out = append(out, runes[i+1])
					i++
				}
				continue
			}
			if next, ok := skipBacktickSub(runes, i); ok {
				i = next - 1
				continue
			}
			out = append(out, ch)
		default:
			out = append(out, ch)
		}
	}
	return string(out), memo.overflow
}

// balancedSubshellAt scans from the `(` at openParen, tracking nesting depth and
// double-quote state, and returns the inner payload plus the index just past the
// matching closing paren. Recursion deeper than 16 levels is rejected.
func balancedSubshellAt(runes []rune, openParen int, depth int) (string, int, bool) {
	return balancedSubshellAtMode(runes, openParen, depth, false)
}

// balancedSubshellAtMode scans from the `(` at openParen, tracking nesting depth and
// double-quote state, and returns the inner payload plus the index just past the
// matching closing paren. Recursion deeper than 16 levels is rejected.
func balancedSubshellAtMode(runes []rune, openParen int, depth int, inArith bool) (string, int, bool) {
	return balancedSubshellAtMemo(runes, openParen, depth, inArith, nil)
}

// balancedSubshellAtMemo scans from the `(` at openParen, tracking nesting depth and
// double-quote state, and returns the inner payload plus the index just past the
// matching closing paren. Recursion deeper than 16 levels is rejected.
func balancedSubshellAtMemo(runes []rune, openParen int, depth int, inArith bool, memo *subScanMemo) (string, int, bool) {
	return balancedSubshellAtMemoMode(runes, openParen, depth, inArith, memo, true)
}

// balancedSubshellAtMemoMode is balancedSubshellAtMemo with the escape
// semantics selected: posixEscapes selects POSIX backslash escaping, while
// false selects PowerShell style quote doubling.
func balancedSubshellAtMemoMode(runes []rune, openParen int, depth int, inArith bool, memo *subScanMemo, posixEscapes bool) (string, int, bool) {
	if depth > 16 {
		if memo != nil {
			memo.overflow = true
		}
		return "", openParen, false
	}
	if memo == nil {
		memo = &subScanMemo{}
	}
	k := (openParen << 1) | int(boolBit(inArith))
	if k < len(memo.failParen) && memo.failParen[k] > 0 && uint8(depth) >= memo.failParen[k]-1 {
		return "", openParen, false
	}
	markFail := func() {
		if memo != nil {
			if need := len(runes) * 2; len(memo.failParen) < need {
				memo.failParen = make([]uint8, need)
			}
			if s := memo.failParen[k]; s == 0 || uint8(depth) < s-1 {
				memo.failParen[k] = uint8(depth + 1)
			}
		}
	}
	depthCount := 0
	inDouble := false
	// caseStack tracks nested `case` constructs (`0`: awaiting selector word,
	// `1`: awaiting `in`, `2`: inside case arms) and inCasePattern is true while
	// a case pattern is pending, so `)` ending a pattern does not close `$(...)`.
	var caseStack []int
	inCasePattern := false
	// atCmdPos is true when the next word begins a command position. It is
	// reset after `(`, newline, `;`, `&`, `|`, `;;`, and control words so that
	// `case`/`esac` are only recognized in command position.
	atCmdPos := true
	casePatternStarted := false
	afterTime := false
	afterCoproc := false
	afterFunc := false
	// pendingHeredocs collects unquoted `<<`/`<<-` delimiters seen on the
	// current line so the closing delimiter lines can be skipped when the
	// newline arrives (a `)` inside a heredoc body is literal).
	var pendingHeredocs []heredocOp
	var word []rune
	hasToken := false
	wordQuoted := false
	resetWord := func() {
		word = word[:0]
		hasToken = false
		wordQuoted = false
	}
	flushWord := func() {
		if !hasToken {
			return
		}
		w := ""
		if !wordQuoted {
			w = string(word)
		}
		if inCasePattern {
			if w == "esac" && len(caseStack) > 0 && atCmdPos && !casePatternStarted {
				caseStack = caseStack[:len(caseStack)-1]
				inCasePattern = false
				atCmdPos = false
			} else {
				casePatternStarted = true
				atCmdPos = false
			}
		} else {
			if afterFunc {
				afterFunc = false
				atCmdPos = true
				resetWord()
				return
			} else if afterCoproc {
				afterCoproc = false
				if w != "case" && w != "if" && w != "while" && w != "until" && w != "for" && w != "select" && w != "{" {
					atCmdPos = true
					resetWord()
					return
				}
				atCmdPos = true
			} else if afterTime {
				if strings.HasPrefix(w, "-") {
					afterTime = true
					atCmdPos = true
					resetWord()
					return
				}
				afterTime = false
			}
			if len(caseStack) > 0 && caseStack[len(caseStack)-1] == 0 {
				caseStack[len(caseStack)-1] = 1
				atCmdPos = false
				resetWord()
				return
			}
			if len(caseStack) > 0 && caseStack[len(caseStack)-1] == 1 {
				if !wordQuoted && w == "in" {
					caseStack[len(caseStack)-1] = 2
					inCasePattern = true
					casePatternStarted = false
					atCmdPos = true
					resetWord()
					return
				}
				caseStack = caseStack[:len(caseStack)-1]
			}
			if atCmdPos && len(caseStack) > 0 && caseStack[len(caseStack)-1] == 2 && !inCasePattern && !wordQuoted && w == "esac" {
				caseStack = caseStack[:len(caseStack)-1]
				atCmdPos = false
				resetWord()
				return
			}
			switch w {
			case "case":
				if atCmdPos {
					caseStack = append(caseStack, 0)
				}
				atCmdPos = false
			case "esac":
				if atCmdPos && len(caseStack) > 0 {
					caseStack = caseStack[:len(caseStack)-1]
					inCasePattern = false
				}
				atCmdPos = false
			case "then", "do", "else", "elif", "{", "!", "if", "while", "until", "for", "select":
				if !atCmdPos {
					atCmdPos = false
				}
			case "time":
				if atCmdPos {
					afterTime = true
				}
			case "coproc":
				if atCmdPos {
					afterCoproc = true
				}
			case "function":
				if atCmdPos {
					afterFunc = true
				}
			default:
				atCmdPos = false
			}
		}
		resetWord()
	}
	for j := openParen; j < len(runes); j++ {
		switch runes[j] {
		case '\\':
			hasToken = true
			wordQuoted = true
			if !posixEscapes {
				// PowerShell style: a backslash is a literal character.
				break
			}
			if inDouble {
				// Inside double quotes a backslash only escapes ", \, $ and `.
				if j+1 < len(runes) && (runes[j+1] == '"' || runes[j+1] == '\\' || runes[j+1] == '$' || runes[j+1] == '`') {
					j++
				}
			} else {
				// Outside double quotes a backslash escapes the next rune so
				// `\(` and `\'` never skew depth or quote scanning.
				if j+1 < len(runes) {
					j++
				}
			}
		case '\'':
			hasToken = true
			wordQuoted = true
			if !inDouble {
				end := findSingleQuoteEndMode(runes, j+1, posixEscapes)
				if end < 0 {
					markFail()
					return "", openParen, false
				}
				j = end
			}
		case '@':
			if !posixEscapes && !inDouble {
				if endIdx, ok := skipPSHereString(runes, j); ok {
					hasToken = true
					wordQuoted = true
					j = endIdx - 1
					continue
				}
			}
		case '"':
			hasToken = true
			wordQuoted = true
			if !posixEscapes && inDouble && j+1 < len(runes) && runes[j+1] == '"' {
				// A doubled `""` is an escaped quote inside double quotes.
				j++
				continue
			}
			inDouble = !inDouble
		case '`':
			hasToken = true
			wordQuoted = true
			if !posixEscapes {
				// PowerShell style: a backtick escapes the next character.
				if j+1 < len(runes) {
					j++
				}
				continue
			}
			if next, ok := skipBacktickSub(runes, j); ok {
				j = next - 1
				continue
			}
		case '#':
			if !inDouble && subCommentStart(runes, openParen, j) {
				resetWord()
				for j+1 < len(runes) && runes[j+1] != '\n' {
					j++
				}
			}
		case '$':
			if posixEscapes && !inDouble && j+1 < len(runes) && runes[j+1] == '\'' {
				hasToken = true
				wordQuoted = true
				end, ok := skipAnsiCString(runes, j)
				if !ok {
					markFail()
					return "", openParen, false
				}
				j = end - 1
				continue
			}
			if j+1 < len(runes) && runes[j+1] == '(' {
				// A nested `$(`: recurse so its own closing paren is consumed
				// without disturbing the outer depth (both inside and outside
				// double quotes).
				hasToken = true
				wordQuoted = true
				_, nestedEnd, ok := balancedSubshellAtMemoMode(runes, j+1, depth+1, false, memo, posixEscapes)
				if !ok {
					markFail()
					return "", openParen, false
				}
				j = nestedEnd - 1
				continue
			}
			if next, ok := skipDollarBraceMemo(runes, j, depth+1, inDouble, memo); ok {
				hasToken = true
				wordQuoted = true
				j = next - 1
				continue
			}
		case '<':
			if !inDouble && j+1 < len(runes) && runes[j+1] == '<' && !inArith {
				if j+2 < len(runes) && runes[j+2] == '<' {
					// `<<<` here-string: skip the run of '<'.
					for j+1 < len(runes) && runes[j+1] == '<' {
						j++
					}
					continue
				}
				// `<<` heredoc operator: parse the delimiter and record it.
				resetWord()
				hd := j + 2
				tabStrip := false
				if hd < len(runes) && runes[hd] == '-' {
					tabStrip = true
					hd++
				}
				for hd < len(runes) && (runes[hd] == ' ' || runes[hd] == '\t') {
					hd++
				}
				quoted := false
				var tag []rune
				for hd < len(runes) {
					r := runes[hd]
					if r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
						r == '>' || r == '<' || r == '|' || r == ';' || r == '&' || r == '(' || r == ')' ||
						(r == '#' && len(tag) == 0 && !quoted) {
						break
					}
					if r == '\'' {
						quoted = true
						hd++
						for hd < len(runes) && runes[hd] != '\'' {
							tag = append(tag, runes[hd])
							hd++
						}
						if hd < len(runes) {
							hd++
						}
						continue
					}
					if r == '"' {
						quoted = true
						hd++
						for hd < len(runes) && runes[hd] != '"' {
							tag = append(tag, runes[hd])
							hd++
						}
						if hd < len(runes) {
							hd++
						}
						continue
					}
					if r == '\\' {
						quoted = true
						if hd+1 < len(runes) {
							tag = append(tag, runes[hd+1])
							hd += 2
						} else {
							hd++
						}
						continue
					}
					tag = append(tag, r)
					hd++
				}
				tagStr := string(tag)
				if tagStr != "" || quoted {
					pendingHeredocs = append(pendingHeredocs, heredocOp{tag: tagStr, tabStrip: tabStrip, quoted: quoted})
				}
				j = hd - 1
				atCmdPos = false
				continue
			}
		case '(':
			if !inDouble {
				flushWord()
				if depthCount == 1 && len(caseStack) > 0 && inCasePattern && !casePatternStarted {
					casePatternStarted = true
					atCmdPos = false
					continue
				}
				if depthCount == 1 && j+1 < len(runes) && runes[j+1] == ')' {
					j++
					atCmdPos = true
					continue
				}
				if j > openParen {
					childArith := inArith || j == openParen+1
					_, nestedEnd, ok := balancedSubshellAtMemoMode(runes, j, depth+1, childArith, memo, posixEscapes)
					if !ok {
						markFail()
						return "", openParen, false
					}
					j = nestedEnd - 1
					atCmdPos = false
					continue
				}
				depthCount++
				atCmdPos = true
			}
		case ')':
			if inDouble {
				// A bare `)` inside double quotes is literal.
				break
			}
			flushWord()
			if depthCount == 1 && len(caseStack) > 0 && inCasePattern {
				// The `)` ends a case pattern instead of closing a subshell.
				inCasePattern = false
				atCmdPos = true
				break
			}
			depthCount--
			if depthCount == 0 {
				return string(runes[openParen+1 : j]), j + 1, true
			}
		case ';', '&', '|':
			if !inDouble && depthCount == 1 {
				flushWord()
				atCmdPos = true
				if runes[j] == '&' && ((j+1 < len(runes) && runes[j+1] == '>') || (j > openParen+1 && (runes[j-1] == '>' || runes[j-1] == '<'))) {
					atCmdPos = false
					resetWord()
					continue
				}
				if runes[j] == ';' && j+1 < len(runes) && (runes[j+1] == ';' || runes[j+1] == '&' || runes[j+1] == '|') {
					if runes[j+1] == ';' {
						j++
						if j+1 < len(runes) && runes[j+1] == '&' {
							j++
						}
					} else {
						j++
					}
					if len(caseStack) > 0 {
						inCasePattern = true
						casePatternStarted = false
					}
				} else if runes[j] == '&' && j+1 < len(runes) && runes[j+1] == '&' {
					j++
				} else if runes[j] == '|' && j+1 < len(runes) && runes[j+1] == '|' {
					j++
				}
			} else {
				resetWord()
			}
		case '\n':
			if !inDouble && depthCount == 1 {
				flushWord()
				atCmdPos = true
				if len(pendingHeredocs) > 0 {
					// Consume each pending heredoc body up to its standalone delimiter line.
					linePos := j + 1
					for _, op := range pendingHeredocs {
						found := false
						for linePos <= len(runes) {
							lineEnd := linePos
							for lineEnd < len(runes) && runes[lineEnd] != '\n' {
								lineEnd++
							}
							lineStr := strings.TrimRight(string(runes[linePos:lineEnd]), "\r")
							if op.tabStrip {
								lineStr = strings.TrimLeft(lineStr, "\t")
							}
							if lineEnd < len(runes) {
								linePos = lineEnd + 1
							} else {
								linePos = len(runes) + 1
							}
							if lineStr == op.tag {
								j = lineEnd
								if j >= len(runes) {
									j = len(runes) - 1
								}
								found = true
								break
							}
						}
						if !found {
							j = len(runes) - 1
							break
						}
					}
					pendingHeredocs = nil
				}
			} else {
				resetWord()
			}
		case ' ', '\t':
			if !inDouble && depthCount == 1 {
				flushWord()
			} else {
				resetWord()
			}
		default:
			if !inDouble && depthCount == 1 {
				word = append(word, runes[j])
				hasToken = true
			} else {
				resetWord()
			}
		}
	}
	markFail()
	return "", openParen, false
}

// processSubAt reports whether runes[i] begins a process substitution `<(` or
// `>(` and, when it does, returns the inner payload plus the index just past the
// matching closing paren.
func processSubAt(runes []rune, i int) (string, int, bool) {
	return processSubAtMemo(runes, i, nil)
}

// processSubAtMemo reports whether runes[i] begins a process substitution `<(` or
// `>(` and, when it does, returns the inner payload plus the index just past the
// matching closing paren.
func processSubAtMemo(runes []rune, i int, memo *subScanMemo) (string, int, bool) {
	if i+1 >= len(runes) || runes[i+1] != '(' {
		return "", i, false
	}
	if runes[i] != '<' && runes[i] != '>' {
		return "", i, false
	}
	return balancedSubshellAtMemo(runes, i+1, 0, false, memo)
}

// extractProcessSubPayloads returns every `<(` / `>(` process substitution
// payload found in s, including payloads nested inside other payloads.
func extractProcessSubPayloads(s string) []string {
	result, _ := extractProcessSubPayloadsChecked(s)
	return result
}

// extractProcessSubPayloadsChecked is like extractProcessSubPayloads but also
// reports whether any nested substitution scan exceeded the recursion limit.
func extractProcessSubPayloadsChecked(s string) ([]string, bool) {
	var payloads []string
	overflow := collectProcessSubPayloadsState([]rune(s), &payloads, false)
	return payloads, overflow
}

// extractOutputProcessSubPayloadsChecked returns every `>(` output process
// substitution payload found in s, plus whether any nested scan overflowed.
func extractOutputProcessSubPayloadsChecked(s string) ([]string, bool) {
	var payloads []string
	overflow := collectProcessSubPayloadsMode([]rune(s), &payloads, false, true)
	return payloads, overflow
}

// extractInputProcessSubPayloadsChecked returns every `<(` input process
// substitution payload found in s, plus whether any nested scan overflowed.
func extractInputProcessSubPayloadsChecked(s string) ([]string, bool) {
	var payloads []string
	overflow := collectProcessSubPayloadsDir([]rune(s), &payloads, false, subDirInput)
	return payloads, overflow
}

// skipPSHereString reports whether runes[i:] starts a PowerShell here-string
// opener (`@'` or `@"` followed by a newline) and returns the index just past
// the closing delimiter when one is found. A plain `@'foo'` never matches: the
// opening quote must be followed by a newline and the closing `'@` / `"@ must
// sit at column 0 of a line.
// psHereStringAt reports whether runes[i:] starts a PowerShell here-string
// opener (`@'` or `@"` followed by a newline) and, when it does, returns the
// opening quote, the index of the first body rune (immediately after the
// opener newline), the index where the closing delimiter line starts (column 0
// of a line), and the index just past the closing `'@` / `"@.
func psHereStringAt(runes []rune, i int) (quote rune, bodyStart, bodyEnd, endIdx int, ok bool) {
	if i+1 >= len(runes) || runes[i] != '@' {
		return 0, i, i, i, false
	}
	q := runes[i+1]
	if q != '\'' && q != '"' {
		return 0, i, i, i, false
	}
	j := i + 2
	for j < len(runes) && (runes[j] == ' ' || runes[j] == '\t') {
		j++
	}
	if j < len(runes) && runes[j] == '\r' {
		j++
	}
	if j >= len(runes) || runes[j] != '\n' {
		return 0, i, i, i, false
	}
	bodyStart = j + 1
	lineStart := bodyStart
	for lineStart < len(runes) {
		if lineStart+1 < len(runes) && runes[lineStart] == q && runes[lineStart+1] == '@' {
			return q, bodyStart, lineStart, lineStart + 2, true
		}
		k := lineStart
		for k < len(runes) && runes[k] != '\n' {
			k++
		}
		if k >= len(runes) {
			break
		}
		lineStart = k + 1
	}
	return 0, i, i, i, false
}

func skipPSHereString(runes []rune, i int) (int, bool) {
	_, _, _, endIdx, ok := psHereStringAt(runes, i)
	return endIdx, ok
}

// collectPSDoubleHereStringDollarParen scans the body of a `@"..."@`
// PowerShell here-string for `$(...)` subexpressions. Quotes inside the body
// are literal: they neither open nor close a string, so bare `'` and `"` runes
// are ignored. Backtick regions are walked with skipBacktickSub so `$(...)`
// nested inside them is still reported alongside top-level ones.
func collectPSDoubleHereStringDollarParen(body []rune, out *[]string, memo *subScanMemo) {
	localMemo := &subScanMemo{}
	for j := 0; j < len(body); j++ {
		switch body[j] {
		case '`':
			if next, ok := skipBacktickSub(body, j); ok {
				collectPSDoubleHereStringDollarParen(body[j+1:next-1], out, localMemo)
				j = next - 1
			}
		case '$':
			if payload, next, ok := dollarParenAtMemoMode(body, j, 0, localMemo, false); ok {
				*out = append(*out, payload)
				if collectDollarParenPayloadsStateMode([]rune(payload), out, false, false) {
					localMemo.overflow = true
				}
				j = next - 1
			}
		}
	}
	if localMemo.overflow && memo != nil {
		memo.overflow = true
	}
}

// stripPSDoubleHereStringDollarParen copies body verbatim except that every
// `$(...)` subexpression is replaced by a single space.
func stripPSDoubleHereStringDollarParen(body []rune, memo *subScanMemo) string {
	localMemo := &subScanMemo{}
	var b strings.Builder
	b.Grow(len(body))
	for j := 0; j < len(body); j++ {
		if body[j] == '$' {
			if _, next, ok := dollarParenAtMemoMode(body, j, 0, localMemo, false); ok {
				b.WriteRune(' ')
				j = next - 1
				continue
			}
		}
		b.WriteRune(body[j])
	}
	if localMemo.overflow && memo != nil {
		memo.overflow = true
	}
	return b.String()
}

const (
	// maxSubDepth bounds recursive extraction of nested `@(...)` array
	// subexpressions.
	maxSubDepth = 8

	// maxPayloads bounds the total `@(...)` payloads collected in a single pass.
	maxPayloads = 64
)

// extractPSArraySubPayloadsChecked returns every unquoted `@(` PowerShell array
// subexpression payload found in s, plus whether the scan breached the
// maxSubDepth / maxPayloads caps.
func extractPSArraySubPayloadsChecked(s string) ([]string, bool) {
	var payloads []string
	overflow := collectPSArraySubPayloadsMode([]rune(s), &payloads, 0, false)
	if strings.Contains(s, "\\\"") {
		var extra []string
		if collectPSArraySubPayloadsMode([]rune(s), &extra, 0, true) {
			overflow = true
		}
		seen := make(map[string]bool, len(payloads))
		for _, p := range payloads {
			seen[p] = true
		}
		for _, p := range extra {
			if !seen[p] {
				seen[p] = true
				payloads = append(payloads, p)
			}
		}
	}
	return payloads, overflow
}

// collectPSArraySubPayloadsMode appends every unquoted `@(...)` payload found in
// runes to out, recursing into nested payloads. depth guards maxSubDepth and the
// length of out guards maxPayloads; either breach reports overflow. When
// posixEscapes is false the text is PowerShell: a backslash is literal and only
// a backtick escapes the rune that follows it.
func collectPSArraySubPayloadsMode(runes []rune, out *[]string, depth int, posixEscapes bool) bool {
	if depth > maxSubDepth {
		return true
	}
	memo := &subScanMemo{}
	inSingle := false
	inDouble := false
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if !posixEscapes && ch == '\'' && i+1 < len(runes) && runes[i+1] == '\'' {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					i++
				}
			case '"':
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '"' {
					i++
					continue
				}
				inDouble = false
			case '`':
				if !posixEscapes {
					if i+1 < len(runes) {
						i++
					}
					continue
				}
				if next, ok := skipBacktickSub(runes, i); ok {
					body := runes[i+1 : next-1]
					if runesContainsAny(body, "@") && collectPSArraySubPayloadsMode(body, out, depth+1, posixEscapes) {
						memo.overflow = true
					}
					i = next - 1
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "@") && collectPSArraySubPayloadsMode(body, out, depth+1, posixEscapes) {
						memo.overflow = true
					}
					i = next - 1
				}
			}
			continue
		}

		switch ch {
		case '\\':
			if posixEscapes {
				i++
			}
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '@':
			if !posixEscapes {
				if end, ok := skipPSHereString(runes, i); ok {
					i = end - 1
					continue
				}
			}
			if i+1 < len(runes) && runes[i+1] == '(' {
				inner, nextIdx, ok := balancedSubshellAtMemoMode(runes, i+1, 0, false, memo, posixEscapes)
				if !ok {
					continue
				}
				if len(*out) >= maxPayloads {
					memo.overflow = true
					continue
				}
				*out = append(*out, inner)
				if runesContainsAny([]rune(inner), "@") && collectPSArraySubPayloadsMode([]rune(inner), out, depth+1, posixEscapes) {
					memo.overflow = true
				}
				i = nextIdx - 1
			}
		case '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					body := runes[i+1 : next-1]
					if runesContainsAny(body, "@") && collectPSArraySubPayloadsMode(body, out, depth+1, posixEscapes) {
						memo.overflow = true
					}
					i = next - 1
				}
			} else {
				if i+1 < len(runes) {
					i++
				}
			}
		case '$':
			if posixEscapes {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					i = endIdx - 1
					continue
				}
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				body := runes[i+2 : next-1]
				if runesContainsAny(body, "@") && collectPSArraySubPayloadsMode(body, out, depth+1, posixEscapes) {
					memo.overflow = true
				}
				i = next - 1
			}
		}
	}
	return memo.overflow
}

// collectPSArraySubPayloads scans runes for `@(...)` payloads using PowerShell
// escape rules.
func collectPSArraySubPayloads(runes []rune, out *[]string, depth int) bool {
	return collectPSArraySubPayloadsMode(runes, out, depth, false)
}

// maxPSArrayUnwrapDepth bounds how deeply unwrapPSArraySubexpressions recurses
// into nested `@(...)` subexpressions.
const maxPSArrayUnwrapDepth = 8

// unwrapPSArraySubexpressions rewrites every unquoted `@(inner)` PowerShell array
// subexpression as a space-padded, recursively unwrapped copy of inner.
func unwrapPSArraySubexpressions(s string) string {
	return unwrapPSArraySubexpressionsMode(s, false)
}

// unwrapPSArraySubexpressionsMode is unwrapPSArraySubexpressions with an escape
// mode switch. When posixEscapes is false a backslash is literal and only a
// backtick escapes the rune that follows it.
func unwrapPSArraySubexpressionsMode(s string, posixEscapes bool) string {
	return unwrapPSArraySubexpressionsDepth(s, 0, posixEscapes)
}

// unwrapPSArraySubexpressionsDepth is the depth-bounded worker for
// unwrapPSArraySubexpressions. Text inside single or double quotes (including
// backtick spans and `$(` substitutions) is copied verbatim.
func unwrapPSArraySubexpressionsDepth(s string, depth int, posixEscapes bool) string {
	if depth > maxPSArrayUnwrapDepth {
		return s
	}
	runes := []rune(s)
	var out strings.Builder
	out.Grow(len(runes))
	memo := &subScanMemo{}
	inSingle := false
	inDouble := false
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if !posixEscapes && ch == '\'' && i+1 < len(runes) && runes[i+1] == '\'' {
				out.WriteRune(ch)
				i++
				out.WriteRune(runes[i])
				continue
			}
			out.WriteRune(ch)
			if ch == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					out.WriteRune(ch)
					i++
					out.WriteRune(runes[i])
					continue
				}
				out.WriteRune(ch)
				continue
			case '"':
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '"' {
					out.WriteRune(ch)
					i++
					out.WriteRune(runes[i])
					continue
				}
				inDouble = false
				out.WriteRune(ch)
				continue
			case '`':
				if !posixEscapes {
					out.WriteRune(ch)
					if i+1 < len(runes) {
						i++
						out.WriteRune(runes[i])
					}
					continue
				}
				if next, ok := skipBacktickSub(runes, i); ok {
					out.WriteString(string(runes[i:next]))
					i = next - 1
					continue
				}
				out.WriteRune(ch)
				continue
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					out.WriteString(string(runes[i:next]))
					i = next - 1
					continue
				}
				out.WriteRune(ch)
				continue
			default:
				out.WriteRune(ch)
				continue
			}
		}

		switch ch {
		case '\\':
			out.WriteRune(ch)
			if posixEscapes && i+1 < len(runes) {
				i++
				out.WriteRune(runes[i])
			}
		case '\'':
			inSingle = true
			out.WriteRune(ch)
		case '"':
			inDouble = true
			out.WriteRune(ch)
		case '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					out.WriteString(string(runes[i:next]))
					i = next - 1
					continue
				}
			}
			out.WriteRune(ch)
			if !posixEscapes && i+1 < len(runes) {
				i++
				out.WriteRune(runes[i])
			}
		case '$':
			if posixEscapes {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					out.WriteString(string(runes[i:endIdx]))
					i = endIdx - 1
					continue
				}
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				out.WriteString(string(runes[i:next]))
				i = next - 1
				continue
			}
			out.WriteRune(ch)
		case '@':
			if !posixEscapes {
				if end, ok := skipPSHereString(runes, i); ok {
					out.WriteString(string(runes[i:end]))
					i = end - 1
					continue
				}
			}
			if i+1 < len(runes) && runes[i+1] == '(' {
				if inner, nextIdx, ok := balancedSubshellAtMemoMode(runes, i+1, 0, false, memo, posixEscapes); ok {
					out.WriteRune(' ')
					out.WriteString(unwrapPSArraySubexpressionsDepth(inner, depth+1, posixEscapes))
					out.WriteRune(' ')
					i = nextIdx - 1
					continue
				}
			}
			out.WriteRune(ch)
		default:
			out.WriteRune(ch)
		}
	}

	return out.String()
}

// collectProcessSubPayloads walks runes tracking single/double quote state and
// appends every balanced `<(`/`>(` payload (and its nested payloads) to out.
func collectProcessSubPayloads(runes []rune, out *[]string) {
	collectProcessSubPayloadsState(runes, out, false)
}

// collectProcessSubPayloadsState walks runes tracking single/double quote state
// and appends every balanced `<(`/`>(` payload (and its nested payloads) to out.
// initDouble sets the initial double-quote state. It reports whether any nested
// substitution scan exceeded the recursion limit.
func collectProcessSubPayloadsState(runes []rune, out *[]string, initDouble bool) bool {
	return collectProcessSubPayloadsMode(runes, out, initDouble, false)
}

// subScanDir selects which process substitution redirections a payload
// collector records.
type subScanDir int

const (
	// subDirBoth records both `<(` and `>(` payloads.
	subDirBoth subScanDir = iota
	// subDirOutput records only `>(` output payloads.
	subDirOutput
	// subDirInput records only `<(` input payloads.
	subDirInput
)

// accepts reports whether a process substitution introduced by ch is recorded
// under this direction filter.
func (d subScanDir) accepts(ch rune) bool {
	switch d {
	case subDirOutput:
		return ch == '>'
	case subDirInput:
		return ch == '<'
	default:
		return true
	}
}

func collectProcessSubPayloadsMode(runes []rune, out *[]string, initDouble, onlyOutput bool) bool {
	dir := subDirBoth
	if onlyOutput {
		dir = subDirOutput
	}
	return collectProcessSubPayloadsDir(runes, out, initDouble, dir)
}

// collectProcessSubPayloadsDir walks runes tracking single/double quote state and
// appends every balanced process substitution payload accepted by dir (and its
// nested payloads) to out. It reports whether any nested substitution scan
// exceeded the recursion limit.
func collectProcessSubPayloadsDir(runes []rune, out *[]string, initDouble bool, dir subScanDir) bool {
	noSingle := initDouble
	inSingle := false
	inDouble := initDouble
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					i++
				}
			case '"':
				if !noSingle {
					inDouble = false
				}
			case '`':
				if next, ok := skipBacktickSub(runes, i); ok {
					body := runes[i+1 : next-1]
					if runesContainsAny(body, "<>") {
						cleaned := stripShellComments(unescapeBacktickPayload(string(body), true), func(string) bool { return true })
						if collectProcessSubPayloadsDir([]rune(cleaned), out, false, dir) {
							memo.overflow = true
						}
					}
					i = next - 1
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "(") {
						if collectProcessSubPayloadsDir(body, out, true, dir) {
							memo.overflow = true
						}
					}
					i = next - 1
				}
			case '<', '>':
				if payload, next, ok := processSubAtMemo(runes, i, memo); ok {
					if dir.accepts(ch) {
						*out = append(*out, payload)
					}
					if collectProcessSubPayloadsDir([]rune(payload), out, false, dir) {
						memo.overflow = true
					}
					i = next - 1
				}
			}
			continue
		}

		switch ch {
		case '\\':
			i++
		case '\'':
			if !noSingle {
				inSingle = true
			}
		case '"':
			inDouble = true
		case '`':
			if next, ok := skipBacktickSub(runes, i); ok {
				body := runes[i+1 : next-1]
				if runesContainsAny(body, "<>") {
					cleaned := stripShellComments(unescapeBacktickPayload(string(body), false), func(string) bool { return true })
					if collectProcessSubPayloadsDir([]rune(cleaned), out, false, dir) {
						memo.overflow = true
					}
				}
				i = next - 1
			}
		case '$':
			if endIdx, ok := skipAnsiCString(runes, i); ok {
				i = endIdx - 1
				continue
			}
			if noSingle {
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "(") {
						if collectProcessSubPayloadsDir(body, out, true, dir) {
							memo.overflow = true
						}
					}
					i = next - 1
				}
			} else if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				body := runes[i+2 : next-1]
				if runesContainsAny(body, "(") {
					if collectProcessSubPayloadsDir(body, out, false, dir) {
						memo.overflow = true
					}
				}
				i = next - 1
			}
		case '<', '>':
			if payload, next, ok := processSubAtMemo(runes, i, memo); ok {
				if dir.accepts(ch) {
					*out = append(*out, payload)
				}
				if collectProcessSubPayloadsDir([]rune(payload), out, false, dir) {
					memo.overflow = true
				}
				i = next - 1
			}
		}
	}
	return memo.overflow
}

// extractDollarParenPayloadsUnquoted returns every `$(` command substitution
// payload found in s without honoring single or double quotes. It skips only
// backslash escapes and recurses into nested payloads.
func extractDollarParenPayloadsUnquoted(s string) []string {
	return extractDollarParenPayloadsUnquotedMode(s, runtime.GOOS != "windows")
}

// extractDollarParenPayloadsUnquotedMode is extractDollarParenPayloadsUnquoted
// with an escape mode switch. When posixEscapes is false PowerShell here-string
// bodies such as `@"..."@` are scanned for nested `$(` payloads.
func extractDollarParenPayloadsUnquotedMode(s string, posixEscapes bool) []string {
	var payloads []string
	collectDollarParenPayloadsUnquotedMode([]rune(s), &payloads, posixEscapes)
	return payloads
}

// collectDollarParenPayloadsUnquoted walks runes skipping only backslash
// escapes and appends every balanced `$(` payload (and its nested payloads) to
// out.
func collectDollarParenPayloadsUnquoted(runes []rune, out *[]string) {
	collectDollarParenPayloadsUnquotedMode(runes, out, runtime.GOOS != "windows")
}

// collectDollarParenPayloadsUnquotedMode is collectDollarParenPayloadsUnquoted
// with an escape mode switch. When posixEscapes is false PowerShell here-string
// forms are honored; when true only backslash escapes are skipped.
func collectDollarParenPayloadsUnquotedMode(runes []rune, out *[]string, posixEscapes bool) {
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		if runes[i] == '\\' {
			i++
			continue
		}
		if runes[i] == '@' {
			if !posixEscapes {
				if q, bodyStart, bodyEnd, endIdx, ok := psHereStringAt(runes, i); ok {
					if q == '"' {
						collectPSDoubleHereStringDollarParen(runes[bodyStart:bodyEnd], out, &subScanMemo{})
					}
					i = endIdx - 1
					continue
				}
			}
		}
		if runes[i] == '$' {
			if payload, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
				*out = append(*out, payload)
				collectDollarParenPayloadsUnquotedMode([]rune(payload), out, posixEscapes)
				i = next - 1
			}
		}
	}
}

// subCommentStart reports whether the `#` at runes[j] begins a comment inside a
// `$(` or `<(` substitution rooted at openParen. A comment starts immediately
// after the opening paren or directly after ASCII whitespace or a shell
// delimiter.
func subCommentStart(runes []rune, openParen, j int) bool {
	if j == openParen+1 {
		return true
	}
	if j <= 0 {
		return false
	}
	prev := runes[j-1]
	switch prev {
	case ' ', '\t', '\n', '\r', '\v', '\f', ';', '&', '|', '(', ')':
		return true
	}
	return false
}

// findSingleQuoteEnd returns the index of the closing single quote at or after
// start, or -1 when the quote is unterminated.
func findSingleQuoteEnd(runes []rune, start int) int {
	return findSingleQuoteEndMode(runes, start, true)
}

// findSingleQuoteEndMode is findSingleQuoteEnd with the escape semantics
// selected: when posixEscapes is true a backslash is not special inside single
// quotes, when it is false a doubled `”` is an escaped quote (PowerShell
// style) and scanning continues past it.
func findSingleQuoteEndMode(runes []rune, start int, posixEscapes bool) int {
	for i := start; i < len(runes); i++ {
		if runes[i] == '\'' {
			if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
				i++
				continue
			}
			return i
		}
	}
	return -1
}

// findDoubleQuoteEnd returns the index of the closing double quote at or after
// start, honoring backslash escapes, or -1 when the quote is unterminated.
func findDoubleQuoteEnd(runes []rune, start int) int {
	return findDoubleQuoteEndMode(runes, start, true)
}

// findDoubleQuoteEndMode is findDoubleQuoteEnd with the escape semantics
// selected: when posixEscapes is true a backslash escapes the next rune, when
// it is false a backslash is literal, a backtick escapes `"` and “ ` “, and a
// doubled `""` is an escaped quote (PowerShell style).
func findDoubleQuoteEndMode(runes []rune, start int, posixEscapes bool) int {
	for i := start; i < len(runes); i++ {
		switch runes[i] {
		case '\\':
			if posixEscapes {
				i++
			}
		case '`':
			if !posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '`') {
				i++
			}
		case '"':
			if !posixEscapes && i+1 < len(runes) && runes[i+1] == '"' {
				i++
				continue
			}
			return i
		}
	}
	return -1
}

// expandBraces expands un-single-quoted `{a,b,...}` brace expressions and
// `{start..end}` / `{start..end..step}` sequence ranges in token into every
// alternative, recursively, capped at maxBraceExpansions results.
//
// Only a `{...}` block containing at least one comma at its own brace nesting
// depth or a valid sequence range is expanded, so plain regexes and empty
// `{}` are left alone. When no expandable block exists the token is returned
// unchanged as a single element.
func expandBraces(token string) []string {
	results, _ := expandBracesChecked(token)
	return results
}

// expandBracesChecked performs the recursive expansion and reports whether the
// result set reached or was truncated at maxBraceExpansions. The bool is true
// when expansion overflowed the cap, letting callers fail closed.
func expandBracesChecked(token string) ([]string, bool) {
	results, overflow := expandBracesCapped(token, maxBraceExpansions)
	return results, overflow
}

// expandBracesRawSegment expands brace sequences in a raw command segment
// before quote removal. It splits the segment into whitespace-delimited raw
// words (honoring quotes, ANSI-C strings, and backslash escapes) so that
// quoted braces and commas never split a word, then expands each word's brace
// sequences while leaving inner quotes intact. It reports overflow when the
// expansion exceeds the cap, letting callers fail closed.
func expandBracesRawSegment(segment string) (string, bool) {
	return expandBracesRawSegmentMode(segment, runtime.GOOS != "windows")
}

// expandBracesRawSegmentMode is expandBracesRawSegment with explicit POSIX
// escape handling.
func expandBracesRawSegmentMode(segment string, posixEscapes bool) (string, bool) {
	words, seps := splitRawWordsMode(segment, posixEscapes)
	var b strings.Builder
	skipHereStrTarget := false
	atLeadingAssign := true
	for idx, tok := range words {
		if idx < len(seps) {
			b.WriteString(seps[idx])
		}
		if skipHereStrTarget {
			skipHereStrTarget = false
			b.WriteString(tok)
			continue
		}
		if strings.HasPrefix(tok, "<<<") {
			if tok == "<<<" {
				skipHereStrTarget = true
			}
			b.WriteString(tok)
			continue
		}
		if atLeadingAssign && isShellEnvAssign(tok) {
			b.WriteString(tok)
			continue
		}
		if atLeadingAssign && !isCommandWrapper(tok) && !strings.HasPrefix(tok, "-") &&
			!strings.HasPrefix(tok, "<") && !strings.HasPrefix(tok, ">") {
			atLeadingAssign = false
		}
		variants, overflow := expandRawBraceTokenMode(tok, posixEscapes)
		if overflow {
			return "", true
		}
		for vi, v := range variants {
			if vi > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(v)
		}
	}
	return b.String(), false
}

// expandRawBraceToken expands brace sequences in a single raw word token,
// leaving quotes intact. It reports overflow when the expansion exceeds the cap.
func expandRawBraceToken(tok string) ([]string, bool) {
	return expandRawBraceTokenMode(tok, runtime.GOOS != "windows")
}

// expandRawBraceTokenMode is expandRawBraceToken with explicit POSIX escape
// handling.
func expandRawBraceTokenMode(tok string, posixEscapes bool) ([]string, bool) {
	return expandRawBraceCappedMode(tok, maxBraceExpansions, posixEscapes)
}

// expandRawBraceCapped performs the recursive raw brace expansion, shrinking the
// remaining budget as results accumulate. It reports whether the cap was reached.
func expandRawBraceCapped(token string, remaining int) ([]string, bool) {
	return expandRawBraceCappedMode(token, remaining, runtime.GOOS != "windows")
}

// expandRawBraceCappedMode is expandRawBraceCapped with explicit POSIX escape
// handling.
func expandRawBraceCappedMode(token string, remaining int, posixEscapes bool) ([]string, bool) {
	if remaining <= 0 {
		return []string{token}, true
	}
	prefix, block, suffix, ok := findBraceBlockRawMode(token, posixEscapes)
	if !ok {
		return []string{token}, false
	}
	var alts []string
	var overflow bool
	if seq, seqOK, seqOverflow := parseBraceSequence(block, remaining); seqOK {
		if seqOverflow {
			overflow = true
		}
		alts = seq
	} else {
		alts = splitTopLevelCommasRawMode(block, posixEscapes)
	}
	if len(alts) == 0 {
		return []string{token}, false
	}
	out := make([]string, 0, len(alts))
	for _, alt := range alts {
		if len(out) >= maxBraceExpansions {
			overflow = true
			break
		}
		sub, subOverflow := expandRawBraceCappedMode(prefix+alt+suffix, remaining-len(out), posixEscapes)
		out = append(out, sub...)
		if subOverflow {
			overflow = true
		}
	}
	if len(out) == 0 {
		return []string{token}, false
	}
	if len(out) > maxBraceExpansions {
		out = out[:maxBraceExpansions]
		overflow = true
	}
	return out, overflow
}

// splitRawWords splits segment into raw word tokens on unquoted whitespace,
// honoring single quotes, double quotes, ANSI-C $'...' strings, and backslash
// escapes so that quoted braces and commas never split a word. It also returns
// the whitespace separator that preceded each word so callers can preserve the
// original spacing between words.
func splitRawWords(segment string) ([]string, []string) {
	return splitRawWordsMode(segment, runtime.GOOS != "windows")
}

// splitRawWordsMode is splitRawWords with explicit POSIX escape handling.
func splitRawWordsMode(segment string, posixEscapes bool) ([]string, []string) {
	var words, seps []string
	var cur []rune
	var sep []rune
	runes := []rune(segment)
	memo := &subScanMemo{}
	inSingle := false
	inDouble := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			seps = append(seps, string(sep))
			cur = cur[:0]
			sep = sep[:0]
		}
	}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		switch {
		case inSingle:
			cur = append(cur, ch)
			if ch == '\'' {
				inSingle = false
			}
		case inDouble:
			if ch == '`' {
				if posixEscapes {
					if next, ok := skipBacktickSub(runes, i); ok {
						cur = append(cur, runes[i:next]...)
						i = next - 1
						continue
					}
				} else if i+1 < len(runes) {
					cur = append(cur, ch, runes[i+1])
					i++
					continue
				}
			}
			if ch == '$' {
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					cur = append(cur, runes[i:next]...)
					i = next - 1
					continue
				}
				if _, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					cur = append(cur, runes[i:next]...)
					i = next - 1
					continue
				}
			}
			cur = append(cur, ch)
			if posixEscapes && ch == '\\' && i+1 < len(runes) {
				i++
				cur = append(cur, runes[i])
			} else if ch == '"' {
				inDouble = false
			}
		case ch == '\\' && posixEscapes:
			cur = append(cur, ch)
			if i+1 < len(runes) {
				i++
				cur = append(cur, runes[i])
			}
		case ch == '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					cur = append(cur, runes[i:next]...)
					i = next - 1
				} else {
					cur = append(cur, ch)
				}
			} else if i+1 < len(runes) {
				cur = append(cur, ch, runes[i+1])
				i++
			} else {
				cur = append(cur, ch)
			}
		case ch == '$':
			if posixEscapes {
				if next, ok := skipAnsiCString(runes, i); ok {
					cur = append(cur, runes[i:next]...)
					i = next - 1
					break
				}
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				cur = append(cur, runes[i:next]...)
				i = next - 1
			} else if _, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
				cur = append(cur, runes[i:next]...)
				i = next - 1
			} else {
				cur = append(cur, ch)
			}
		case ch == '\'':
			inSingle = true
			cur = append(cur, ch)
		case ch == '"':
			inDouble = true
			cur = append(cur, ch)
		case ch == '<' || ch == '>':
			if _, next, ok := processSubAtMemo(runes, i, memo); ok {
				cur = append(cur, runes[i:next]...)
				i = next - 1
			} else {
				cur = append(cur, ch)
			}
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			if len(cur) > 0 {
				flush()
			}
			sep = append(sep, ch)
		default:
			cur = append(cur, ch)
		}
	}
	flush()
	return words, seps
}

// findBraceBlockRaw locates the first unquoted `{...}` block that carries a
// comma at its own nesting depth or a valid brace sequence, skipping single
// quotes, double quotes, ANSI-C $'...' strings, and backslash escapes so that
// quoted braces and commas never terminate or split a block. It returns the
// text before the block, the block body, and the text after the closing brace.
// skipRawSpecialToken skips escapes, quotes, backtick/dollar-brace substitutions,
// and ANSI-C strings starting at runes[i], returning the index just past the
// construct and true when runes[i] begins one of those constructs.
func skipRawSpecialToken(runes []rune, i int) (int, bool) {
	return skipRawSpecialTokenMemo(runes, i, nil)
}

// skipRawSpecialTokenMemo is skipRawSpecialToken with a shared memo for
// dollar-brace substitution scans.
func skipRawSpecialTokenMemo(runes []rune, i int, memo *subScanMemo) (int, bool) {
	return skipRawSpecialTokenMemoMode(runes, i, memo, runtime.GOOS != "windows")
}

// skipRawSpecialTokenMemoMode is skipRawSpecialTokenMemo with explicit POSIX
// escape handling.
func skipRawSpecialTokenMemoMode(runes []rune, i int, memo *subScanMemo, posixEscapes bool) (int, bool) {
	switch runes[i] {
	case '\\':
		if posixEscapes {
			if i+1 < len(runes) {
				return i + 2, true
			}
			return i + 1, true
		}
		return i, false
	case '\'':
		for j := i + 1; j < len(runes); j++ {
			if !posixEscapes && runes[j] == '\'' && j+1 < len(runes) && runes[j+1] == '\'' {
				j++
				continue
			}
			if runes[j] == '\'' {
				return j + 1, true
			}
		}
		return len(runes), true
	case '"':
		for j := i + 1; j < len(runes); j++ {
			if posixEscapes && runes[j] == '\\' {
				j++
				continue
			}
			if !posixEscapes && runes[j] == '"' && j+1 < len(runes) && runes[j+1] == '"' {
				j++
				continue
			}
			if !posixEscapes && runes[j] == '`' && j+1 < len(runes) && (runes[j+1] == '"' || runes[j+1] == '`') {
				j++
				continue
			}
			if runes[j] == '`' {
				if posixEscapes {
					if next, ok := skipBacktickSub(runes, j); ok {
						j = next - 1
						continue
					}
				} else if j+1 < len(runes) {
					j++
					continue
				}
			}
			if runes[j] == '$' {
				if next, ok := skipDollarBraceMemo(runes, j, 0, true, memo); ok {
					j = next - 1
					continue
				}
				if _, next, ok := dollarParenAtMemoMode(runes, j, 0, memo, posixEscapes); ok {
					j = next - 1
					continue
				}
			}
			if runes[j] == '"' {
				return j + 1, true
			}
		}
		return len(runes), true
	case '<', '>':
		if _, next, ok := processSubAtMemo(runes, i, memo); ok {
			return next, true
		}
		return i, false
	case '`':
		if posixEscapes {
			if next, ok := skipBacktickSub(runes, i); ok {
				return next, true
			}
		} else if i+2 < len(runes) {
			return i + 2, true
		}
		return len(runes), true
	case '$':
		if posixEscapes {
			if next, ok := skipAnsiCString(runes, i); ok {
				return next, true
			}
		}
		if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
			return next, true
		}
		if _, next, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
			return next, true
		}
	}
	return i, false
}

func findBraceBlockRaw(token string) (string, string, string, bool) {
	return findBraceBlockRawMode(token, runtime.GOOS != "windows")
}

// findBraceBlockRawMode is findBraceBlockRaw with explicit POSIX escape
// handling.
func findBraceBlockRawMode(token string, posixEscapes bool) (string, string, string, bool) {
	runes := []rune(token)
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		if next, ok := skipRawSpecialTokenMemoMode(runes, i, memo, posixEscapes); ok {
			i = next - 1
			continue
		}
		if runes[i] != '{' {
			continue
		}
		end, ok := matchBraceBlockRawMode(runes, i, posixEscapes)
		if !ok {
			// Unterminated `{`: skip this `{` and keep scanning for later blocks.
			continue
		}
		block := runes[i+1 : end]
		if hasTopLevelCommaRawMode(string(block), posixEscapes) {
			return string(runes[:i]), string(block), string(runes[end+1:]), true
		}
		if isBraceSequenceSyntax(string(block)) {
			return string(runes[:i]), string(block), string(runes[end+1:]), true
		}
		// Comma-free, non-sequence block (regex quantifier, wrapper around nested braces):
		// advance past the opening `{` so any nested/subsequent valid block still expands.
		continue
	}
	return "", "", "", false
}

// matchBraceBlockRaw returns the index of the `}` matching the `{` at start,
// skipping quoted regions so that quoted braces never affect the match.
func matchBraceBlockRaw(runes []rune, start int) (int, []rune, bool) {
	end, ok := matchBraceBlockRawMode(runes, start, runtime.GOOS != "windows")
	if !ok {
		return -1, nil, false
	}
	return end, runes[start+1 : end], true
}

// matchBraceBlockRawMode is matchBraceBlockRaw with explicit POSIX escape
// handling.
func matchBraceBlockRawMode(runes []rune, start int, posixEscapes bool) (int, bool) {
	depth := 0
	memo := &subScanMemo{}
	for i := start; i < len(runes); i++ {
		if next, ok := skipRawSpecialTokenMemoMode(runes, i, memo, posixEscapes); ok {
			i = next - 1
			continue
		}
		switch runes[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

// hasTopLevelCommaRaw reports whether block contains a comma at brace depth
// zero, skipping quoted regions so that quoted commas never count.
func hasTopLevelCommaRaw(block []rune) bool {
	return hasTopLevelCommaRawMode(string(block), runtime.GOOS != "windows")
}

// hasTopLevelCommaRawMode is hasTopLevelCommaRaw with explicit POSIX escape
// handling.
func hasTopLevelCommaRawMode(block string, posixEscapes bool) bool {
	depth := 0
	memo := &subScanMemo{}
	runes := []rune(block)
	for i := 0; i < len(runes); i++ {
		if next, ok := skipRawSpecialTokenMemoMode(runes, i, memo, posixEscapes); ok {
			i = next - 1
			continue
		}
		switch runes[i] {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

// splitTopLevelCommasRaw splits a brace block body on commas that sit at brace
// depth zero, skipping quoted regions so that quoted commas never split and
// quoted braces never change the depth.
func splitTopLevelCommasRaw(block []rune) []string {
	return splitTopLevelCommasRawMode(string(block), runtime.GOOS != "windows")
}

// splitTopLevelCommasRawMode is splitTopLevelCommasRaw with explicit POSIX
// escape handling.
func splitTopLevelCommasRawMode(block string, posixEscapes bool) []string {
	var parts []string
	depth := 0
	start := 0
	memo := &subScanMemo{}
	runes := []rune(block)
	for i := 0; i < len(runes); i++ {
		if next, ok := skipRawSpecialTokenMemoMode(runes, i, memo, posixEscapes); ok {
			i = next - 1
			continue
		}
		switch runes[i] {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, string(runes[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, string(runes[start:]))
	return parts
}

// expandBracesCapped performs the recursive expansion, shrinking the remaining
// budget as results accumulate. It reports whether the cap was reached.
func expandBracesCapped(token string, remaining int) ([]string, bool) {
	if remaining <= 0 {
		return []string{token}, true
	}
	prefix, block, suffix, ok := findBraceBlock(token)
	if !ok {
		return []string{token}, false
	}
	var alts []string
	var overflow bool
	if seq, seqOK, seqOverflow := parseBraceSequence(block, remaining); seqOK {
		if seqOverflow {
			overflow = true
		}
		alts = seq
	} else {
		alts = splitTopLevelCommas([]rune(block))
	}
	if len(alts) == 0 {
		return []string{token}, false
	}
	out := make([]string, 0, len(alts))
	for _, alt := range alts {
		if len(out) >= maxBraceExpansions {
			overflow = true
			break
		}
		sub, subOverflow := expandBracesCapped(prefix+alt+suffix, remaining-len(out))
		out = append(out, sub...)
		if subOverflow {
			overflow = true
		}
	}
	if len(out) == 0 {
		return []string{token}, false
	}
	if len(out) > maxBraceExpansions {
		out = out[:maxBraceExpansions]
		overflow = true
	}
	return out, overflow
}

// findBraceBlock locates the first un-single-quoted `{...}` block that carries a
// comma at its own nesting depth or a valid brace sequence, returning the text
// before the block, the block body, and the text after the closing brace.
func findBraceBlock(token string) (string, string, string, bool) {
	runes := []rune(token)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if ch != '{' {
			continue
		}
		end, block, ok := matchBraceBlock(runes, i)
		if !ok {
			// Unterminated `{`: everything after it is literal.
			return "", "", "", false
		}
		if hasTopLevelComma(block) {
			return string(runes[:i]), string(block), string(runes[end+1:]), true
		}
		if isBraceSequenceSyntax(string(block)) {
			return string(runes[:i]), string(block), string(runes[end+1:]), true
		}
		// Comma-free, non-sequence block (regex quantifier, empty braces):
		// skip past it.
		i = end
	}
	return "", "", "", false
}

// matchBraceBlock returns the index of the `}` matching the `{` at start along
// with the block body between them.
func matchBraceBlock(runes []rune, start int) (int, []rune, bool) {
	depth := 0
	for i := start; i < len(runes); i++ {
		ch := runes[i]
		switch ch {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, runes[start+1 : i], true
			}
		}
	}
	return -1, nil, false
}

// hasTopLevelComma reports whether block contains a comma at brace depth zero.
func hasTopLevelComma(block []rune) bool {
	depth := 0
	for i := 0; i < len(block); i++ {
		ch := block[i]
		switch ch {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

// splitTopLevelCommas splits a brace block body on commas that sit at brace
// depth zero, ignoring commas nested inside inner braces or single quotes.
func splitTopLevelCommas(block []rune) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(block); i++ {
		ch := block[i]
		switch ch {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, string(block[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, string(block[start:]))
	return parts
}

// parseBraceSequence parses a `{start..end}` or `{start..end..step}` brace
// sequence. Both endpoints must be either single ASCII letters of matching case
// or base-10 integers. step is optional, defaults to 1, and must be positive.
// At most limit items are generated; overflow reports that the sequence was cut
// short because further items remained.
func parseBraceSequence(block string, limit int) (seq []string, ok bool, overflow bool) {
	if limit <= 0 {
		limit = maxBraceExpansions
	}
	parts := strings.Split(block, "..")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, false, false
	}
	step := 1
	if len(parts) == 3 {
		n, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if err != nil || n == 0 {
			return nil, false, false
		}
		if n < 0 {
			step = -n
		} else {
			step = n
		}
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	if isSingleASCIIAlpha(startStr) && isSingleASCIIAlpha(endStr) {
		if isUpperAlpha(startStr[0]) != isUpperAlpha(endStr[0]) {
			return nil, false, false
		}
		start := rune(startStr[0])
		end := rune(endStr[0])
		var out []string
		if start <= end {
			for c := start; c <= end; c += rune(step) {
				if len(out) >= limit {
					return out, len(out) > 0, true
				}
				out = append(out, string(c))
			}
		} else {
			for c := start; c >= end; c -= rune(step) {
				if len(out) >= limit {
					return out, len(out) > 0, true
				}
				out = append(out, string(c))
			}
		}
		return out, len(out) > 0, false
	}

	startNum, err1 := strconv.Atoi(startStr)
	endNum, err2 := strconv.Atoi(endStr)
	if err1 != nil || err2 != nil {
		return nil, false, false
	}
	var out []string
	if startNum <= endNum {
		for n := startNum; n <= endNum; n += step {
			if len(out) >= limit {
				return out, len(out) > 0, true
			}
			out = append(out, strconv.Itoa(n))
		}
	} else {
		for n := startNum; n >= endNum; n -= step {
			if len(out) >= limit {
				return out, len(out) > 0, true
			}
			out = append(out, strconv.Itoa(n))
		}
	}
	return out, len(out) > 0, false
}

// isBraceSequenceSyntax reports whether block has the shape of a brace
// sequence (`start..end` or `start..end..step`) without allocating any slice.
func isBraceSequenceSyntax(block string) bool {
	i := strings.Index(block, "..")
	if i < 0 {
		return false
	}
	startStr := strings.TrimSpace(block[:i])
	rest := block[i+2:]
	j := strings.Index(rest, "..")
	endStr := rest
	stepStr := ""
	if j >= 0 {
		endStr = rest[:j]
		stepStr = rest[j+2:]
	}
	endStr = strings.TrimSpace(endStr)
	if isSingleASCIIAlpha(startStr) && isSingleASCIIAlpha(endStr) {
		if isUpperAlpha(startStr[0]) != isUpperAlpha(endStr[0]) {
			return false
		}
	} else {
		if _, err := strconv.Atoi(startStr); err != nil {
			return false
		}
		if _, err := strconv.Atoi(endStr); err != nil {
			return false
		}
	}
	if j >= 0 {
		n, err := strconv.Atoi(strings.TrimSpace(stepStr))
		if err != nil || n == 0 {
			return false
		}
	}
	return true
}

func isSingleASCIIAlpha(s string) bool {
	return len(s) == 1 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))
}

func isUpperAlpha(c byte) bool {
	return c >= 'A' && c <= 'Z'
}

// isCommandWrapper reports whether token is a command wrapper, shell keyword or
// control-flow prefix whose arguments may hide the real command (and therefore
// a nested shell invocation).
func isCommandWrapper(token string) bool {
	switch normalizeCmdBase(token) {
	case "command", "exec", "nohup", "env", "sudo", "su", "time", "nice", "timeout", "chroot", "builtin", "setsid", "wt", "wt.exe", "stdbuf", "doas", "ionice", "taskset", "flock", "start", "start.exe", "{", "(",
		"!", "if", "then", "else", "elif", "do", "while", "until", "coproc", "function",
		"busybox", "unshare", "script", "caffeinate", "fakeroot", "strace":
		return true
	}
	return false
}

// addCWD appends filepath.Clean(dir) to the monotonic CWD set when dir is
// non-empty, not already present, and the set is still below its cap. Entries
// are never removed or overwritten, so an earlier CWD stays reachable even
// after `cd /nonexistent`, `pushd`/`popd`, `cd -`, or a subshell `(cd /tmp)`.
//
// The returned bool reports overflow: it is true when dir is non-empty, not
// already present in cwds, and len(cwds) >= maxCWDSetEntries, meaning the new
// directory could not be recorded. Callers can fail closed when CWD tracking
// saturates.
func addCWD(cwds []string, dir string) ([]string, bool) {
	if dir == "" {
		return cwds, false
	}
	clean := filepath.Clean(dir)
	for _, existing := range cwds {
		if existing == clean {
			return cwds, false
		}
	}
	if len(cwds) >= maxCWDSetEntries {
		return cwds, true
	}
	return append(cwds, clean), false
}

// newCWDSet seeds a monotonic CWD set with cwd, falling back to repoDir when
// cwd is empty. The overflow bool from addCWD is discarded here because a
// single seed entry can never saturate the 64-entry cap.
func newCWDSet(cwd, repoDir string) []string {
	cwds := make([]string, 0, maxCWDSetEntries)
	seed := cwd
	if seed == "" {
		seed = repoDir
	}
	cwds, _ = addCWD(cwds, seed)
	return cwds
}

// stripShellComments removes unquoted shell comments and completed heredoc
// bodies from s.
//
// A `#` only begins a comment when it sits outside single and double quotes
// and either starts the string or directly follows ASCII whitespace or a shell
// delimiter (`;`, `&`, `|`, `(`, `)`, `{`, `}`). When a comment begins,
// everything up to (but preserving) the next `\n` is dropped. Inside quotes or
// mid-token (e.g. `foo#bar`) the `#` is preserved literally. A `#` inside a
// plain double-quoted string is always literal.
//
// Inside double quotes, `\"` is treated as an escape on POSIX (runtime.GOOS !=
// "windows") or when the caller's isPOSIX predicate reports the current
// segment is POSIX; on Windows the predicate is consulted per `;`, `&`, `|` or
// newline delimited segment. `$(` command substitutions inside double quotes
// are resolved with dollarParenAt and recursively comment-stripped so `#`
// comments within them are stripped too.
//
// isPOSIX may be nil, in which case double-quote backslash escapes are only
// honored on POSIX runtimes.
func stripShellComments(s string, isPOSIX func(prefix string) bool) string {
	runes := []rune(s)
	var out strings.Builder
	out.Grow(len(runes))

	memo := &subScanMemo{}
	inSingle := false
	inDouble := false
	segStart := 0
	doubleStart := -1
	curIdx := 0

	posixDouble := func() bool {
		if runtime.GOOS != "windows" {
			return true
		}
		if isPOSIX == nil {
			return false
		}
		if doubleStart < 0 {
			return isPOSIX(string(runes[:curIdx]))
		}
		return isPOSIX(string(runes[segStart:doubleStart]))
	}

	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		curIdx = i

		if inSingle {
			out.WriteRune(ch)
			if !posixDouble() && ch == '\'' && i+1 < len(runes) && runes[i+1] == '\'' {
				i++
				out.WriteRune(runes[i])
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') && posixDouble() {
					out.WriteRune(ch)
					i++
					out.WriteRune(runes[i])
					continue
				}
				out.WriteRune(ch)
				continue
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					out.WriteString(string(runes[i:next]))
					i = next - 1
					continue
				}
				if i+1 < len(runes) && runes[i+1] == '(' {
					if inner, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
						out.WriteString("$(")
						out.WriteString(stripShellComments(inner, isPOSIX))
						out.WriteString(")")
						i = endIdx - 1
						continue
					}
				}
				out.WriteRune(ch)
				continue
			case '`':
				if !posixDouble() {
					out.WriteRune(ch)
					if i+1 < len(runes) {
						i++
						out.WriteRune(runes[i])
					}
					continue
				}
				if next, ok := skipBacktickSub(runes, i); ok {
					out.WriteString(string(runes[i:next]))
					i = next - 1
					continue
				}
				out.WriteRune(ch)
				continue
			case '"':
				if !posixDouble() && i+1 < len(runes) && runes[i+1] == '"' {
					out.WriteRune(ch)
					i++
					out.WriteRune(runes[i])
					continue
				}
				inDouble = false
				doubleStart = -1
				out.WriteRune(ch)
				continue
			default:
				// A `#` inside a plain double-quoted string is literal.
				out.WriteRune(ch)
				continue
			}
		}

		switch ch {
		case '\\':
			out.WriteRune(ch)
			if i+1 < len(runes) {
				i++
				out.WriteRune(runes[i])
			}
		case '$':
			if posixDouble() {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					out.WriteString(string(runes[i:endIdx]))
					i = endIdx - 1
					continue
				}
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				out.WriteString(string(runes[i:next]))
				i = next - 1
				continue
			}
			out.WriteRune(ch)
		case '\'':
			inSingle = true
			out.WriteRune(ch)
		case '"':
			inDouble = true
			doubleStart = i
			out.WriteRune(ch)
		case ';', '&', '|', '\n':
			segStart = i + 1
			out.WriteRune(ch)
		case '@':
			if !posixDouble() {
				if nextIdx, ok := skipPSHereString(runes, i); ok {
					out.WriteString(string(runes[i:nextIdx]))
					i = nextIdx - 1
					segStart = nextIdx
					continue
				}
			}
			out.WriteRune(ch)
		case '<':
			if i+1 < len(runes) && runes[i+1] == '#' {
				j := i + 2
				closed := false
				for j+1 < len(runes) {
					if runes[j] == '#' && runes[j+1] == '>' {
						closed = true
						break
					}
					j++
				}
				if closed {
					out.WriteRune(' ')
					i = j + 1
					continue
				}
				// Unterminated `<#` stays literal; do not swallow the rest.
				out.WriteRune('<')
				continue
			}
			out.WriteRune(ch)
		case '#':
			atLineStart := i == 0
			if !atLineStart {
				prev := runes[i-1]
				atLineStart = prev == ' ' || prev == '\t' || prev == '\r' || prev == '\n' ||
					prev == ';' || prev == '&' || prev == '|' || prev == '(' || prev == ')' || prev == '{' || prev == '}'
			}
			if atLineStart {
				// Skip through the comment but preserve any terminating newline.
				for i+1 < len(runes) && runes[i+1] != '\n' {
					i++
				}
				if i+1 < len(runes) && runes[i+1] == '\n' {
					i++
					out.WriteRune('\n')
				}
			} else {
				out.WriteRune(ch)
			}
		case '`':
			if posixDouble() {
				if next, ok := skipBacktickSub(runes, i); ok {
					out.WriteString(string(runes[i:next]))
					i = next - 1
					continue
				}
			} else {
				out.WriteRune(ch)
				if i+1 < len(runes) {
					out.WriteRune(runes[i+1])
					i++
				}
				continue
			}
			out.WriteRune(ch)
		default:
			out.WriteRune(ch)
		}
	}

	return out.String()
}

// stripShellCommentsAndHereDocs strips shell comments from s and then removes
// completed unquoted heredoc bodies, returning the comment-stripped script
// along with the heredoc bodies that were dropped.
func stripShellCommentsAndHereDocs(s string, isPOSIX func(prefix string) bool) (string, []heredocBody) {
	return extractAndStripHereDocs(stripShellComments(s, isPOSIX))
}

// heredocBody records a heredoc body that was stripped from a script. quoted
// reports whether the heredoc tag was quoted (`'...'`, `"..."`) or escaped with
// a leading backslash, meaning the body is literal and not subject to expansion.
type heredocBody struct {
	text   string
	quoted bool
}

// heredocOp records a single heredoc operator found on a line: the tag, whether
// the operator was written as `<<-` (tabStrip), and whether the tag was quoted
// or escaped (quoted).
type heredocOp struct {
	tag      string
	tabStrip bool
	quoted   bool
}

// extractAndStripHereDocs removes completed unquoted heredoc bodies from s and
// returns the stripped script along with the bodies that were dropped.
//
// Quote state is tracked across lines so a `<<EOF` appearing inside a
// multi-line single- or double-quoted string never triggers a heredoc. For
// each unquoted `<<[-]?TAG` (or `<<[-]?['"]TAG['"]`) whose ASCII identifier tag
// `[A-Za-z_][A-Za-z0-9_-]*` has a matching standalone closing line later in s,
// the lines between the opening line's newline and the closing tag line are
// dropped while the closing tag line and its terminating newline are preserved.
// Heredocs without a matching closing line are left untouched.
func extractAndStripHereDocs(s string) (string, []heredocBody) {
	lines := splitKeepNewlines(s)
	var out strings.Builder
	out.Grow(len(s))
	var bodies []heredocBody

	inSingle := false
	inDouble := false
	var arithSub []int

	for i := 0; i < len(lines); i++ {
		line := lines[i]

		ops, endSingle, endDouble, nextArith := heredocOps(line, inSingle, inDouble, arithSub)
		inSingle = endSingle
		inDouble = endDouble
		arithSub = nextArith

		if len(ops) == 0 {
			out.WriteString(line)
			continue
		}

		// Write the opening line, then drop each heredoc body while preserving
		// the closing tag lines.
		out.WriteString(line)

		searchStart := i + 1
		for _, op := range ops {
			closeIdx := -1
			for j := searchStart; j < len(lines); j++ {
				lineBody := strings.TrimRight(lines[j], "\r\n")
				if op.tabStrip {
					lineBody = strings.TrimLeft(lineBody, "\t")
				}
				if lineBody == op.tag {
					closeIdx = j
					break
				}
			}
			if closeIdx < 0 {
				// No matching closing line: leave the heredoc body intact.
				continue
			}

			bodies = append(bodies, heredocBody{
				text:   strings.Join(lines[searchStart:closeIdx], ""),
				quoted: op.quoted,
			})
			// Emit the closing tag line and skip past it.
			out.WriteString(lines[closeIdx])
			searchStart = closeIdx + 1
			i = closeIdx
		}
	}

	return out.String(), bodies
}

// splitKeepNewlines splits s into lines, each retaining its trailing `\n` (and
// any preceding `\r`). A trailing line without a newline is returned as-is.
func splitKeepNewlines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// heredocTag scans line, which begins with the given quote state, for an
// unquoted heredoc operator ending in `<<[-]?TAG` or `<<[-]?['"]TAG['"]`. Only
// ASCII identifier tags are accepted; ok is false otherwise. `<<` operators
// appearing inside single quotes, double quotes, or behind an unquoted
// backslash are ignored, as are `\\` and `\"` escapes within double quotes.
//
// tabStrip reports whether the operator was written as `<<-`. quoted reports
// whether the tag was wrapped in quotes or escaped with a leading backslash.
// endSingle and endDouble report the quote state at the end of the line so
// callers can carry it across lines.
func heredocOps(line string, startSingle, startDouble bool, startArith []int) ([]heredocOp, bool, bool, []int) {
	runes := []rune(line)
	var ops []heredocOp
	memo := &subScanMemo{}
	inSingle := startSingle
	inDouble := startDouble
	arithSub := append([]int(nil), startArith...)

	for i := 0; i < len(runes); i++ {
		c := runes[i]

		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '$' || runes[i+1] == '`') {
					i++
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					i = next - 1
					continue
				}
				if _, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
					i = endIdx - 1
					continue
				}
				if i+2 < len(runes) && runes[i+1] == '(' && runes[i+2] == '(' {
					arithSub = append(arithSub, 0)
					i += 2
					continue
				}
			case '(':
				if len(arithSub) > 0 {
					arithSub[len(arithSub)-1]++
				}
			case ')':
				if len(arithSub) > 0 {
					if arithSub[len(arithSub)-1] > 0 {
						arithSub[len(arithSub)-1]--
					} else if i+1 < len(runes) && runes[i+1] == ')' {
						arithSub = arithSub[:len(arithSub)-1]
						i++
					}
				}
			case '`':
				if next, ok := skipBacktickSub(runes, i); ok {
					i = next - 1
					continue
				}
			case '"':
				inDouble = false
			}
			continue
		}

		// Outside quotes.
		if c == '\\' {
			i++
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if c == '"' {
			inDouble = true
			continue
		}
		if endIdx, ok := skipAnsiCString(runes, i); ok {
			i = endIdx - 1
			continue
		}
		if c == '$' {
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				i = next - 1
				continue
			}
			if _, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
				i = endIdx - 1
				continue
			}
			if i+2 < len(runes) && runes[i+1] == '(' && runes[i+2] == '(' {
				arithSub = append(arithSub, 0)
				i += 2
				continue
			}
		}
		if len(arithSub) > 0 {
			if c == '(' {
				arithSub[len(arithSub)-1]++
			} else if c == ')' {
				if arithSub[len(arithSub)-1] > 0 {
					arithSub[len(arithSub)-1]--
				} else if i+1 < len(runes) && runes[i+1] == ')' {
					arithSub = arithSub[:len(arithSub)-1]
					i++
				}
			}
		}
		if (c == '<' || c == '>') && i+1 < len(runes) && runes[i+1] == '(' {
			if _, endIdx, ok := processSubAtMemo(runes, i, memo); ok {
				i = endIdx - 1
				continue
			}
		}
		if c == '<' && i+1 < len(runes) && runes[i+1] == '<' {
			if len(arithSub) > 0 {
				i++
				continue
			}
			if i+2 < len(runes) && runes[i+2] == '<' {
				// `<<<` here-string: skip the run of '<'.
				for i+1 < len(runes) && runes[i+1] == '<' {
					i++
				}
				continue
			}
			// `<<` heredoc operator.
			j := i + 2
			tabStrip := false
			if j < len(runes) && runes[j] == '-' {
				tabStrip = true
				j++
			}
			for j < len(runes) && (runes[j] == ' ' || runes[j] == '\t') {
				j++
			}
			quoted := false
			var tag []rune
			for j < len(runes) {
				r := runes[j]
				if r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
					r == '>' || r == '<' || r == '|' || r == ';' || r == '&' || r == '(' || r == ')' ||
					(r == '#' && len(tag) == 0 && !quoted) {
					break
				}
				if r == '\'' {
					quoted = true
					j++
					for j < len(runes) && runes[j] != '\'' {
						tag = append(tag, runes[j])
						j++
					}
					if j < len(runes) {
						j++
					}
					continue
				}
				if r == '"' {
					quoted = true
					j++
					for j < len(runes) && runes[j] != '"' {
						tag = append(tag, runes[j])
						j++
					}
					if j < len(runes) {
						j++
					}
					continue
				}
				if r == '\\' {
					quoted = true
					if j+1 < len(runes) {
						tag = append(tag, runes[j+1])
						j += 2
					} else {
						j++
					}
					continue
				}
				tag = append(tag, r)
				j++
			}
			tagStr := string(tag)
			if tagStr != "" || quoted {
				ops = append(ops, heredocOp{tag: tagStr, tabStrip: tabStrip, quoted: quoted})
			}
			i = j - 1
		}
	}

	return ops, inSingle, inDouble, arithSub
}

// unescapeBacktickPayload resolves the escape sequences that may appear inside
// a backtick command-substitution payload: \` -> `, \$ -> $, and \\ -> \.
// When inDouble is true, \" -> \" is resolved as well. Any other backslash is
// left untouched.
func unescapeBacktickPayload(s string, inDouble bool) string {
	runes := []rune(s)
	var out strings.Builder
	out.Grow(len(runes))
	for i := 0; i < len(runes); i++ {
		if runes[i] == '\\' && i+1 < len(runes) {
			if inDouble && runes[i+1] == '"' {
				out.WriteRune('"')
				i++
				continue
			}
			switch runes[i+1] {
			case '`', '$', '\\':
				out.WriteRune(runes[i+1])
				i++
				continue
			}
		}
		out.WriteRune(runes[i])
	}
	return out.String()
}

// extractBacktickPayloadsSafe extracts POSIX `...` command substitution
// payloads from s while respecting single quotes, double quotes, and escapes.
//
// Backticks inside single-quoted '...' strings are ignored, single quotes inside
// double-quoted "..." strings stay literal (while `...` inside double quotes is
// still extracted), and a backslash outside single quotes escapes the following
// rune so \` does not toggle backtick state.
func extractBacktickPayloadsSafe(s string) []string {
	var payloads []string
	extractBacktickPayloadsState([]rune(s), &payloads, false)
	return payloads
}

// extractBacktickPayloadsState extracts POSIX `...` command substitution
// payloads from runes, appending each to *out. initDouble reports whether the
// scan starts inside a double-quoted string; when it does, single-quote state
// is not tracked (noSingle) so an unpaired ' cannot block extraction, and a
// closing " does not end the double-quoted context.
func extractBacktickPayloadsState(runes []rune, out *[]string, initDouble bool) {
	noSingle := initDouble
	inSingle := false
	inDouble := initDouble
	memo := &subScanMemo{}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					i++
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					body := runes[i+2 : next-1]
					if runesContainsAny(body, "`") {
						extractBacktickPayloadsState(body, out, true)
					}
					i = next - 1
					continue
				}
				if payload, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
					extractBacktickPayloadsState([]rune(payload), out, false)
					i = endIdx - 1
					continue
				}
			case '"':
				if !noSingle {
					inDouble = false
				}
			case '`':
				start := i + 1
				end := start
				for end < len(runes) && runes[end] != '`' {
					if runes[end] == '\\' && end+1 < len(runes) {
						end += 2
						continue
					}
					end++
				}
				if end < len(runes) {
					unescaped := unescapeBacktickPayload(string(runes[start:end]), true)
					*out = append(*out, unescaped)
					extractBacktickPayloadsState([]rune(unescaped), out, false)
					i = end
				}
			}
			continue
		}

		switch ch {
		case '\\':
			i++
		case '$':
			if !noSingle {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					i = endIdx - 1
					continue
				}
			}
			if payload, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
				extractBacktickPayloadsState([]rune(payload), out, false)
				i = endIdx - 1
				continue
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, noSingle, memo); ok {
				body := runes[i+2 : next-1]
				if runesContainsAny(body, "`") {
					extractBacktickPayloadsState(body, out, noSingle)
				}
				i = next - 1
				continue
			}
		case '\'':
			if !noSingle {
				inSingle = true
			}
		case '"':
			inDouble = true
		case '`':
			start := i + 1
			end := start
			for end < len(runes) && runes[end] != '`' {
				if runes[end] == '\\' && end+1 < len(runes) {
					end += 2
					continue
				}
				end++
			}
			if end < len(runes) {
				unescaped := unescapeBacktickPayload(string(runes[start:end]), false)
				*out = append(*out, unescaped)
				extractBacktickPayloadsState([]rune(unescaped), out, false)
				i = end
			}
		}
	}
}

// extractBacktickPayloadsUnquoted extracts POSIX `...` command substitution
// payloads from s without tracking '...' or "..." quote state. Only `\` escapes
// (\\ and \`) are honored, so an unpaired ' in an unquoted heredoc never blocks
// backtick extraction.
func extractBacktickPayloadsUnquoted(s string) []string {
	var payloads []string
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if ch == '\\' {
			i++
			continue
		}
		if ch == '`' {
			start := i + 1
			end := start
			for end < len(runes) && runes[end] != '`' {
				if runes[end] == '\\' && end+1 < len(runes) {
					end += 2
					continue
				}
				end++
			}
			if end < len(runes) {
				payloads = append(payloads, unescapeBacktickPayload(string(runes[start:end]), false))
				i = end
			}
		}
	}
	return payloads
}

// isPSBlockMethodWord reports whether w is a PowerShell collection method name
// that can be invoked with a scriptblock argument, e.g. `.ForEach({...})`.
func isPSBlockMethodWord(w string) bool {
	if dot := strings.LastIndexByte(w, '.'); dot >= 0 && dot+1 < len(w) {
		w = w[dot+1:]
	}
	switch w {
	case "foreach", "where", "filter", "all", "any", "select", "sort", "group",
		"invoke", "begininvoke", "endinvoke":
		return true
	}
	return false
}

// isPSBlockParamFlag reports whether w is an unambiguous single-dash
// PowerShell parameter that introduces a scriptblock argument, e.g.
// `-Process`, `-Begin`, `-End`, `-ScriptBlock`, `-Parallel`,
// `-InitializationScript`, `-FilterScript` or `-Action`. Double-dash flags
// (`--...`) are never treated as scriptblock parameters.
func isPSBlockParamFlag(w string) bool {
	if !strings.HasPrefix(w, "-") || strings.HasPrefix(w, "--") {
		return false
	}
	return (len(w) >= 3 && (strings.HasPrefix("-process", w) ||
		strings.HasPrefix("-begin", w) ||
		strings.HasPrefix("-end", w) ||
		strings.HasPrefix("-scriptblock", w))) ||
		(len(w) >= 4 && (strings.HasPrefix("-parallel", w) ||
			strings.HasPrefix("-filterscript", w) ||
			strings.HasPrefix("-action", w))) ||
		(len(w) >= 5 && strings.HasPrefix("-initializationscript", w))
}

// isPSBlockCmdletWord reports whether w is a PowerShell cmdlet or alias that
// takes a scriptblock argument, e.g. `% {...}` or `Where-Object {...}`.
func isPSBlockCmdletWord(w string) bool {
	switch w {
	case "%", "?", "foreach", "foreach-object", "where", "where-object",
		"invoke-command", "icm", "-scriptblock", "-process", "-begin", "-end",
		"start-job", "sajb", "start-threadjob",
		"sort-object", "sort", "group-object", "group", "select-object", "select",
		"format-table", "ft", "format-list", "fl", "measure-object", "measure":
		return true
	}
	return isPSBlockParamFlag(w)
}

// isBraceBlockContext reports whether an unquoted `{` at the current scan
// position is in a command position where a brace block is expected.
func isBraceBlockContext(atStart bool, lastDelim rune, prevWord string) bool {
	if atStart {
		return true
	}
	switch lastDelim {
	case ';', '|', '&', ')', '.', '\n':
		return true
	case '(':
		return true
	default:
		if isPSBlockParamFlag(prevWord) {
			return true
		}
	}
	switch prevWord {
	case "then", "do", "else", "elif", "try", "catch", "finally",
		"%", "?", "foreach", "foreach-object", "measure-command", "trace-command",
		"where", "where-object", "invoke-command", "icm",
		"filter", "function", "-scriptblock",
		"-begin", "-process", "-end",
		"begin", "process", "end", "dynamicparam", "clean",
		"trap", "switch", "default", "data", "parallel", "sequence",
		"start-job", "sajb", "start-threadjob", "-parallel", "-initializationscript",
		"sort-object", "sort", "group-object", "group", "select-object", "select",
		"format-table", "ft", "format-list", "fl", "measure-object", "measure":
		return true
	}
	return false
}

// findBalancedBraceEnd scans runes starting at openIdx (which must point at an
// unquoted '{') and returns the index of the matching '}'. It returns -1 if no
// matching brace is found. It respects single/double quotes, $'...' ANSI-C
// strings, ${...}, $(...), backtick subexpressions, and backslash escapes.
func findBalancedBraceEnd(runes []rune, openIdx int, memo *subScanMemo, posixEscapes bool) int {
	braceDepth := 1
	j := openIdx + 1
	for j < len(runes) && braceDepth > 0 {
		c := runes[j]
		if c == '\'' {
			j++
			for j < len(runes) {
				if runes[j] == '\'' {
					if !posixEscapes && j+1 < len(runes) && runes[j+1] == '\'' {
						j += 2
						continue
					}
					break
				}
				j++
			}
			j++
			continue
		}
		if c == '"' {
			j++
			for j < len(runes) {
				if posixEscapes && runes[j] == '\\' {
					j += 2
					continue
				}
				if !posixEscapes && runes[j] == '`' && j+1 < len(runes) {
					j += 2
					continue
				}
				if runes[j] == '"' {
					if !posixEscapes && j+1 < len(runes) && runes[j+1] == '"' {
						j += 2
						continue
					}
					break
				}
				j++
			}
			j++
			continue
		}
		if posixEscapes && c == '\\' {
			j += 2
			continue
		}
		if !posixEscapes && c == '<' && j+1 < len(runes) && runes[j+1] == '#' {
			j += 2
			for j+1 < len(runes) && !(runes[j] == '#' && runes[j+1] == '>') {
				j++
			}
			if j+1 < len(runes) && runes[j] == '#' && runes[j+1] == '>' {
				j += 2
			} else {
				j = len(runes)
			}
			continue
		}
		if !posixEscapes && c == '#' {
			for j < len(runes) && runes[j] != '\n' {
				j++
			}
			continue
		}
		if c == '$' {
			if posixEscapes {
				if next, ok := skipAnsiCString(runes, j); ok {
					j = next
					continue
				}
			}
			if next, ok := skipDollarBraceMemo(runes, j, 0, false, memo); ok {
				j = next
				continue
			}
			if j+1 < len(runes) && runes[j+1] == '(' {
				if _, endIdx, ok := dollarParenAtMemo(runes, j, 0, memo); ok {
					j = endIdx
					continue
				}
			}
			j++
			continue
		}
		if c == '`' {
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, j); ok {
					j = next
					continue
				}
			} else {
				if j+1 < len(runes) {
					j++
				}
				j++
				continue
			}
			j++
			continue
		}
		if c == '@' {
			if !posixEscapes {
				if endIdx, ok := skipPSHereString(runes, j); ok {
					j = endIdx
					continue
				}
			}
			j++
			continue
		}
		if c == '{' {
			braceDepth++
		} else if c == '}' {
			braceDepth--
			if braceDepth == 0 {
				return j
			}
		}
		j++
	}
	return -1
}

// extractUnquotedBraceBlockPayloads scans s for unquoted `{...}` brace blocks
// that appear in a command position (after a block keyword, delimiter, or at
// the start of input) and returns the inner text of each block. Named-FD
// redirections (`{fd}>`, `{fd}<`) and non-block brace syntax (sequences,
// top-level commas) are skipped.
func extractUnquotedBraceBlockPayloads(s string) []string {
	return extractUnquotedBraceBlockPayloadsMode(s, runtime.GOOS != "windows")
}

// extractPSHashtableBracePayloads scans a PowerShell hashtable literal that
// begins at runes[atIdx] ('@' followed by '{') and collects the inner text of
// every nested brace block used as a value (key = { ... }). It returns the
// collected payloads, the index of the hashtable's closing brace, and whether
// a hashtable literal was found at atIdx.
func extractPSHashtableBracePayloads(runes []rune, atIdx int, memo *subScanMemo, posixEscapes bool) ([]string, int, bool) {
	if atIdx+1 >= len(runes) || runes[atIdx] != '@' || runes[atIdx+1] != '{' {
		return nil, atIdx, false
	}
	end := findBalancedBraceEnd(runes, atIdx+1, memo, posixEscapes)
	if end <= atIdx+1 {
		return nil, atIdx, false
	}
	var blocks []string
	inS := false
	inD := false
	for k := atIdx + 2; k < end; k++ {
		ch := runes[k]
		switch {
		case inS:
			if ch == '\'' {
				if !posixEscapes && k+1 < end && runes[k+1] == '\'' {
					k++
					continue
				}
				inS = false
			}
		case inD:
			if ch == '"' {
				if !posixEscapes && k+1 < end && runes[k+1] == '"' {
					k++
					continue
				}
				inD = false
				continue
			}
			if !posixEscapes && ch == '`' && k+1 < end {
				k++
				continue
			}
			if ch == '\\' && posixEscapes && k+1 < end && (runes[k+1] == '"' || runes[k+1] == '\\') {
				k++
				continue
			}
		case ch == '\'':
			inS = true
			continue
		case ch == '"':
			inD = true
			continue
		case ch == '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, k); ok {
					k = next - 1
					continue
				}
			} else {
				if k+1 < end {
					k++
				}
				continue
			}
		case ch == '$' && k+1 < end && runes[k+1] == '(':
			if _, next, ok := dollarParenAtMemoMode(runes, k, 0, memo, posixEscapes); ok {
				k = next - 1
				continue
			}
		case ch == '@':
			if !posixEscapes {
				if nextIdx, ok := skipPSHereString(runes, k); ok {
					k = nextIdx - 1
					continue
				}
			}
			if k+1 < end && runes[k+1] == '{' {
				if nestedBlocks, htEnd, ok := extractPSHashtableBracePayloads(runes, k, memo, posixEscapes); ok {
					blocks = append(blocks, nestedBlocks...)
					k = htEnd
					continue
				}
			}
		case ch == '{':
			if bEnd := findBalancedBraceEnd(runes, k, memo, posixEscapes); bEnd > k {
				inner := string(runes[k+1 : bEnd])
				if inner != "" {
					blocks = append(blocks, inner)
					blocks = append(blocks, extractUnquotedBraceBlockPayloadsMode(inner, false)...)
				}
				k = bEnd
				continue
			}
		}
		if inS || inD || ch != '=' {
			continue
		}
		m := k + 1
		for m < end && (runes[m] == ' ' || runes[m] == '\t' || runes[m] == '\r' || runes[m] == '\n') {
			m++
		}
		if m >= end || runes[m] != '{' {
			continue
		}
		bEnd := findBalancedBraceEnd(runes, m, memo, posixEscapes)
		if bEnd <= m {
			continue
		}
		inner := string(runes[m+1 : bEnd])
		blocks = append(blocks, inner)
		if inner != "" {
			blocks = append(blocks, extractUnquotedBraceBlockPayloadsMode(inner, false)...)
		}
		k = bEnd
	}
	return blocks, end, true
}

func extractUnquotedBraceBlockPayloadsMode(s string, posixEscapes bool) []string {
	if !strings.ContainsRune(s, '{') {
		return nil
	}
	runes := []rune(s)
	memo := &subScanMemo{}
	var out []string
	inSingle := false
	inDouble := false
	atStart := true
	var lastDelim rune
	prevWord := ""
	expectSwitchBlock := false
	expectPSCmdletBlock := false
	afterPSBlock := false
	methodParenDepth := 0
	expectCatchBlock := false
	expectFuncBlock := false
	wordBuf := []rune{}

	flushWord := func() {
		if len(wordBuf) == 0 {
			return
		}
		w := strings.ToLower(string(wordBuf))
		wordBuf = wordBuf[:0]
		if w == "switch" {
			expectSwitchBlock = true
		}
		if w == "catch" || w == "trap" {
			expectCatchBlock = true
		}
		if w == "function" || w == "filter" {
			expectFuncBlock = true
		}
		if isPSBlockParamFlag(w) {
			expectPSCmdletBlock = true
			prevWord = w
			return
		}
		switch w {
		case "start-job", "sajb", "start-threadjob", "invoke-command", "icm",
			"foreach-object", "where-object", "-parallel", "-initializationscript",
			"sort-object", "sort", "group-object", "group", "select-object", "select",
			"format-table", "ft", "format-list", "fl", "measure-object", "measure",
			"%", "?", "foreach", "where", "-scriptblock", "-filepath", "-process", "-begin", "-end",
			"measure-command", "trace-command",
			"begin", "process", "end", "dynamicparam", "clean":
			expectPSCmdletBlock = true
		}
		prevWord = w
		if methodParenDepth == 0 && !strings.HasPrefix(w, "-") {
			afterPSBlock = false
		}
	}

	discardWord := func() {
		wordBuf = wordBuf[:0]
	}

	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			if ch == '\'' {
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}

		if inDouble {
			switch ch {
			case '\\':
				if posixEscapes && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\' || runes[i+1] == '`' || runes[i+1] == '$') {
					i++
				}
			case '$':
				if next, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					i = next - 1
					continue
				}
				if i+1 < len(runes) && runes[i+1] == '(' {
					if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
						i = endIdx - 1
						continue
					}
				}
			case '`':
				if !posixEscapes {
					if i+1 < len(runes) {
						i++
					}
					continue
				}
				if next, ok := skipBacktickSub(runes, i); ok {
					i = next - 1
					continue
				}
			case '"':
				if !posixEscapes && i+1 < len(runes) && runes[i+1] == '"' {
					i++
					continue
				}
				inDouble = false
			}
			continue
		}

		switch ch {
		case '\'':
			flushWord()
			inSingle = true
			atStart = false
			continue
		case '"':
			flushWord()
			inDouble = true
			atStart = false
			continue
		case '\\':
			if posixEscapes {
				flushWord()
				i++
				atStart = false
				continue
			}
			wordBuf = append(wordBuf, ch)
			atStart = false
			continue
		case '$':
			if posixEscapes {
				if endIdx, ok := skipAnsiCString(runes, i); ok {
					if methodParenDepth > 0 {
						discardWord()
					} else {
						flushWord()
					}
					i = endIdx - 1
					atStart = false
					continue
				}
			}
			if next, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
				if methodParenDepth > 0 {
					discardWord()
				} else {
					flushWord()
				}
				i = next - 1
				atStart = false
				continue
			}
			if i+1 < len(runes) && runes[i+1] == '(' {
				if _, endIdx, ok := dollarParenAtMemoMode(runes, i, 0, memo, posixEscapes); ok {
					if methodParenDepth > 0 {
						discardWord()
					} else {
						flushWord()
					}
					i = endIdx - 1
					atStart = false
					continue
				}
			}
			wordBuf = append(wordBuf, ch)
			atStart = false
			continue
		case '`':
			if posixEscapes {
				if next, ok := skipBacktickSub(runes, i); ok {
					flushWord()
					i = next - 1
					atStart = false
					continue
				}
			} else {
				if i+1 < len(runes) {
					i++
				}
				atStart = false
				continue
			}
			wordBuf = append(wordBuf, ch)
			atStart = false
			continue
		case '@':
			if !posixEscapes {
				if nextIdx, ok := skipPSHereString(runes, i); ok {
					flushWord()
					i = nextIdx - 1
					atStart = false
					continue
				}
			}
			if runes[i] == '@' && i+1 < len(runes) && runes[i+1] == '{' {
				if blocks, htEnd, ok := extractPSHashtableBracePayloads(runes, i, memo, posixEscapes); ok {
					flushWord()
					out = append(out, blocks...)
					i = htEnd
					lastDelim = '}'
					atStart = false
					continue
				}
			}
			wordBuf = append(wordBuf, ch)
			atStart = false
			continue
		case '(':
			flushWord()
			switch {
			case methodParenDepth > 0:
				methodParenDepth++
			case isPSBlockMethodWord(prevWord), isPSBlockCmdletWord(prevWord), expectPSCmdletBlock:
				expectPSCmdletBlock = true
				methodParenDepth = 1
			default:
				prevWord = ""
				expectPSCmdletBlock = false
			}
			lastDelim = '('
			atStart = false
			continue
		case ')':
			flushWord()
			if methodParenDepth > 0 {
				methodParenDepth--
				if methodParenDepth == 0 {
					expectPSCmdletBlock = false
				}
			}
			lastDelim = ')'
			prevWord = ""
			afterPSBlock = false
			atStart = false
			continue
		}

		if ch == ' ' || ch == '\t' || ch == '\r' {
			flushWord()
			if prevWord != "" {
				lastDelim = ' '
			}
			continue
		}

		if ch == '{' {
			flushWord()
			psBlockCtx := methodParenDepth > 0 || expectPSCmdletBlock || afterPSBlock ||
				isPSBlockMethodWord(prevWord) || isPSBlockCmdletWord(prevWord)
			afterPSBlockCtx := afterPSBlock && lastDelim == '}'
			if isBraceBlockContext(atStart, lastDelim, prevWord) || expectSwitchBlock || expectCatchBlock || expectFuncBlock || expectPSCmdletBlock || afterPSBlockCtx || psBlockCtx {
				end := findBalancedBraceEnd(runes, i, memo, posixEscapes)
				if end > 0 {
					if end+1 < len(runes) && (runes[end+1] == '>' || runes[end+1] == '<') && end-i-1 > 0 {
						ident := runes[i+1 : end]
						valid := len(ident) > 0 && ((ident[0] >= 'A' && ident[0] <= 'Z') || (ident[0] >= 'a' && ident[0] <= 'z') || ident[0] == '_')
						if valid {
							for _, r := range ident[1:] {
								if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
									valid = false
									break
								}
							}
						}
						if valid {
							i = end
							lastDelim = '}'
							prevWord = ""
							expectPSCmdletBlock = false
							atStart = false
							continue
						}
					}
					wasSwitch := expectSwitchBlock
					expectSwitchBlock = false
					expectCatchBlock = false
					wasFunc := expectFuncBlock
					expectFuncBlock = false
					wasPSBlock := expectPSCmdletBlock || afterPSBlockCtx || psBlockCtx || wasFunc
					expectPSCmdletBlock = false
					afterPSBlock = wasPSBlock || isPSBlockCmdletWord(strings.ToLower(prevWord))
					inner := string(runes[i+1 : end])
					if strings.TrimSpace(inner) != "" && !isBraceSequenceSyntax(inner) && (wasPSBlock || !hasTopLevelCommaRawMode(inner, posixEscapes) || strings.ContainsAny(inner, ";|&\n \t")) {
						out = append(out, inner)
					} else if hasTopLevelCommaRawMode(inner, posixEscapes) && strings.ContainsRune(inner, '{') {
						out = append(out, extractUnquotedBraceBlockPayloadsMode(inner, posixEscapes)...)
					}
					if wasSwitch {
						innerRunes := []rune(inner)
						for k := 0; k < len(innerRunes); k++ {
							if innerRunes[k] == '{' {
								armEnd := findBalancedBraceEnd(innerRunes, k, nil, posixEscapes)
								if armEnd > 0 {
									armInner := string(innerRunes[k+1 : armEnd])
									if strings.TrimSpace(armInner) != "" {
										out = append(out, armInner)
									}
									k = armEnd
								}
							}
						}
					}
					i = end
					lastDelim = '}'
					prevWord = ""
					atStart = false
					continue
				}
			}
			wordBuf = append(wordBuf, ch)
			afterPSBlock = false
			atStart = false
			continue
		}

		if ch == ';' || ch == '|' || ch == '&' || ch == '\n' || (ch == '.' && len(wordBuf) == 0) {
			flushWord()
			lastDelim = ch
			prevWord = ""
			afterPSBlock = false
			expectSwitchBlock = false
			expectCatchBlock = false
			expectFuncBlock = false
			expectPSCmdletBlock = false
			atStart = false
			continue
		}

		wordBuf = append(wordBuf, ch)
		if len(wordBuf) == 1 || wordBuf[0] != '-' {
			afterPSBlock = false
		}
		atStart = false
	}

	flushWord()
	return out
}

// stripLeadingRedirections walks from the start of segment, skipping whitespace
// and repeated leading shell redirections, and returns the remaining command
// slice. Recognized redirections include `[fd]<target`, `[fd]>target`,
// `[fd]>>target`, `[fd]<>target`, `&>target`, `&>>target`, `<>target`, `>&fd`
// and `<&fd`; process substitutions (`<(`, `>(`) and heredocs (`<<`) are not
// treated as redirections. Targets are read while honoring quotes, `$'...'`
// (via skipAnsiCString) and `\` escapes.
func stripLeadingRedirections(segment string) string {
	return stripSegmentRedirections(segment)
}

// stripSegmentRedirections removes standalone and fd-prefixed shell
// redirections anywhere in segment (`[fd]<target`, `[fd]>target`, `[fd]>>target`,
// `[fd]>|target`, `[fd]<>target`, `&>target`, `&>>target`, `>&fd`, `<&fd`,
// `<<<target`, `<<[-]tag`) while preserving normal tokens, quotes, `$'...'`,
// backtick substitutions, `${...}`, `$(...)`, and process substitutions `<(`/ `>(`.
func stripSegmentRedirections(segment string) string {
	posix := runtime.GOOS != "windows" || hasPOSIXShellPrefix(segment) || hasPOSIXShellPrefixBehindWrapper(segment)
	stripped := stripSegmentRedirectionsWithEscapes(segment, posix)
	if !posix {
		posixStripped := stripSegmentRedirectionsWithEscapes(segment, true)
		if hasPOSIXShellPrefix(posixStripped) || hasPOSIXShellPrefixBehindWrapper(posixStripped) {
			return posixStripped
		}
	}
	return stripped
}

func stripSegmentRedirectionsWithEscapes(segment string, posixEscapes bool) string {
	runes := []rune(segment)
	var out strings.Builder
	out.Grow(len(runes))
	memo := &subScanMemo{}

	isSpace := func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\v' || r == '\f'
	}
	isDelim := func(r rune) bool {
		return isSpace(r) || r == '<' || r == '>' || r == ';' || r == '|' || r == '&' || r == ')'
	}

	skipTarget := func(pos int) int {
		for pos < len(runes) && (runes[pos] == ' ' || runes[pos] == '\t') {
			pos++
		}
		for pos < len(runes) {
			c := runes[pos]
			if (c == '<' || c == '>') && pos+1 < len(runes) && runes[pos+1] == '(' {
				if _, end, ok := processSubAtMemo(runes, pos, memo); ok {
					pos = end
					continue
				}
			}
			if isDelim(c) {
				break
			}
			if c == '\\' && posixEscapes {
				if pos+1 < len(runes) {
					pos += 2
				} else {
					pos++
				}
				continue
			}
			if !posixEscapes && c == '`' {
				pos += 2
				continue
			}
			if posixEscapes {
				if endIdx, ok := skipAnsiCString(runes, pos); ok {
					pos = endIdx
					continue
				}
				if endIdx, ok := skipBacktickSub(runes, pos); ok {
					pos = endIdx
					continue
				}
			}
			if endIdx, ok := skipDollarBraceMemo(runes, pos, 0, false, memo); ok {
				pos = endIdx
				continue
			}
			if _, endIdx, ok := dollarParenAtMemo(runes, pos, 0, memo); ok {
				pos = endIdx
				continue
			}
			if c == '\'' {
				pos++
				for pos < len(runes) && runes[pos] != '\'' {
					pos++
				}
				if pos < len(runes) {
					pos++
				}
				continue
			}
			if c == '"' {
				pos++
				for pos < len(runes) && runes[pos] != '"' {
					if runes[pos] == '\\' && posixEscapes && pos+1 < len(runes) {
						pos++
						pos++
						continue
					}
					if !posixEscapes && runes[pos] == '`' {
						pos += 2
						continue
					}
					if posixEscapes {
						if endIdx, ok := skipBacktickSub(runes, pos); ok {
							pos = endIdx
							continue
						}
					}
					if endIdx, ok := skipDollarBraceMemo(runes, pos, 0, true, memo); ok {
						pos = endIdx
						continue
					}
					if _, endIdx, ok := dollarParenAtMemo(runes, pos, 0, memo); ok {
						pos = endIdx
						continue
					}
					pos++
				}
				if pos < len(runes) {
					pos++
				}
				continue
			}
			pos++
		}
		return pos
	}

	matchRedirOp := func(pos int, atBoundary bool) (int, bool) {
		if pos >= len(runes) {
			return pos, false
		}
		if runes[pos] == '&' && pos+1 < len(runes) && runes[pos+1] == '>' {
			if pos+2 < len(runes) && runes[pos+2] == '>' {
				return pos + 3, true
			}
			return pos + 2, true
		}
		j := pos
		if atBoundary {
			if runes[pos] == '{' && pos+2 < len(runes) {
				first := runes[pos+1]
				if (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_' {
					k := pos + 2
					for k < len(runes) {
						c := runes[k]
						if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
							k++
							continue
						}
						break
					}
					if k+1 < len(runes) && runes[k] == '}' && (runes[k+1] == '<' || runes[k+1] == '>') {
						j = k + 1
					}
				}
			}
			if j == pos {
				for j < len(runes) && runes[j] >= '0' && runes[j] <= '9' {
					j++
				}
			}
		}
		if j >= len(runes) {
			return pos, false
		}
		switch runes[j] {
		case '>':
			if j+1 < len(runes) && runes[j+1] == '(' {
				return pos, false
			}
			if j+1 < len(runes) && (runes[j+1] == '>' || runes[j+1] == '|' || runes[j+1] == '&') {
				return j + 2, true
			}
			return j + 1, true
		case '<':
			if j+1 < len(runes) && runes[j+1] == '(' {
				return pos, false
			}
			if j+1 < len(runes) && runes[j+1] == '<' {
				if j+2 < len(runes) && runes[j+2] == '<' {
					k := j + 3
					for k < len(runes) && runes[k] == '<' {
						k++
					}
					return k, true
				}
				k := j + 2
				if k < len(runes) && runes[k] == '-' {
					k++
				}
				return k, true
			}
			if j+1 < len(runes) && (runes[j+1] == '>' || runes[j+1] == '&') {
				return j + 2, true
			}
			return j + 1, true
		default:
			return pos, false
		}
	}

	atBoundary := true
	lastWrittenSpace := true
	for i := 0; i < len(runes); {
		ch := runes[i]
		if ch == '\\' && posixEscapes {
			out.WriteRune(ch)
			if i+1 < len(runes) {
				out.WriteRune(runes[i+1])
				i += 2
			} else {
				i++
			}
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if ch == '\'' {
			start := i
			i++
			for i < len(runes) && runes[i] != '\'' {
				i++
			}
			if i < len(runes) {
				i++
			}
			out.WriteString(string(runes[start:i]))
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if ch == '"' {
			start := i
			i++
			for i < len(runes) && runes[i] != '"' {
				if runes[i] == '\\' && posixEscapes && i+1 < len(runes) {
					i += 2
					continue
				}
				if !posixEscapes && runes[i] == '`' && i+1 < len(runes) {
					i += 2
					continue
				}
				if posixEscapes {
					if endIdx, ok := skipBacktickSub(runes, i); ok {
						i = endIdx
						continue
					}
				}
				if endIdx, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					i = endIdx
					continue
				}
				if _, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
					i = endIdx
					continue
				}
				i++
			}
			if i < len(runes) {
				i++
			}
			out.WriteString(string(runes[start:i]))
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if posixEscapes {
			if endIdx, ok := skipAnsiCString(runes, i); ok {
				out.WriteString(string(runes[i:endIdx]))
				i = endIdx
				atBoundary = false
				lastWrittenSpace = false
				continue
			}
		}
		if posixEscapes {
			if endIdx, ok := skipBacktickSub(runes, i); ok {
				out.WriteString(string(runes[i:endIdx]))
				i = endIdx
				atBoundary = false
				lastWrittenSpace = false
				continue
			}
		}
		if !posixEscapes && ch == '`' {
			if i+1 < len(runes) {
				out.WriteString(string(runes[i : i+2]))
				i += 2
			} else {
				out.WriteRune(ch)
				i++
			}
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if endIdx, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
			out.WriteString(string(runes[i:endIdx]))
			i = endIdx
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if _, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
			out.WriteString(string(runes[i:endIdx]))
			i = endIdx
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if _, endIdx, ok := processSubAtMemo(runes, i, memo); ok {
			out.WriteString(string(runes[i:endIdx]))
			i = endIdx
			atBoundary = false
			lastWrittenSpace = false
			continue
		}
		if !posixEscapes && ch == '@' {
			if endIdx, ok := skipPSHereString(runes, i); ok {
				out.WriteString(string(runes[i:endIdx]))
				i = endIdx
				atBoundary = false
				lastWrittenSpace = false
				continue
			}
		}
		if opEnd, ok := matchRedirOp(i, atBoundary); ok {
			i = skipTarget(opEnd)
			if !lastWrittenSpace && i < len(runes) && !isSpace(runes[i]) {
				out.WriteRune(' ')
				lastWrittenSpace = true
			}
			atBoundary = true
			continue
		}
		out.WriteRune(ch)
		lastWrittenSpace = isSpace(ch)
		atBoundary = isSpace(ch) || ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')'
		i++
	}
	return strings.TrimSpace(out.String())
}

func extractHereStringPayloadsMode(segment string, posixEscapes bool) []string {
	runes := []rune(segment)
	var out []string
	memo := &subScanMemo{}

	isSpace := func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\v' || r == '\f'
	}

	unquoteHereString := func(word string) string {
		w := strings.TrimSpace(word)
		if w == "" {
			return ""
		}
		if len(w) >= 3 && w[0] == '$' && w[1] == '\'' && w[len(w)-1] == '\'' {
			return w[2 : len(w)-1]
		}
		if len(w) >= 2 && w[0] == '\'' && w[len(w)-1] == '\'' {
			return w[1 : len(w)-1]
		}
		if len(w) >= 2 && w[0] == '"' && w[len(w)-1] == '"' {
			return w[1 : len(w)-1]
		}
		return w
	}

	for i := 0; i < len(runes); {
		ch := runes[i]

		if ch == '\\' && posixEscapes {
			i += 2
			continue
		}

		if ch == '\'' {
			i++
			for i < len(runes) && runes[i] != '\'' {
				i++
			}
			if i < len(runes) {
				i++
			}
			continue
		}

		if ch == '"' {
			i++
			for i < len(runes) && runes[i] != '"' {
				if runes[i] == '\\' && posixEscapes && i+1 < len(runes) {
					i += 2
					continue
				}
				if posixEscapes {
					if endIdx, ok := skipBacktickSub(runes, i); ok {
						i = endIdx
						continue
					}
				} else if runes[i] == '`' {
					if i+1 < len(runes) {
						i++
					}
					i++
					continue
				}
				if endIdx, ok := skipDollarBraceMemo(runes, i, 0, true, memo); ok {
					i = endIdx
					continue
				}
				if _, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
					i = endIdx
					continue
				}
				i++
			}
			if i < len(runes) {
				i++
			}
			continue
		}

		if posixEscapes {
			if endIdx, ok := skipAnsiCString(runes, i); ok {
				i = endIdx
				continue
			}
		}

		if posixEscapes {
			if endIdx, ok := skipBacktickSub(runes, i); ok {
				i = endIdx
				continue
			}
		} else if ch == '`' {
			if i+1 < len(runes) {
				i++
			}
			i++
			continue
		}

		if endIdx, ok := skipDollarBraceMemo(runes, i, 0, false, memo); ok {
			i = endIdx
			continue
		}

		if _, endIdx, ok := dollarParenAtMemo(runes, i, 0, memo); ok {
			i = endIdx
			continue
		}

		if _, endIdx, ok := processSubAtMemo(runes, i, memo); ok {
			i = endIdx
			continue
		}

		if ch == '<' && i+2 < len(runes) && runes[i+1] == '<' && runes[i+2] == '<' {
			j := i
			for j < len(runes) && runes[j] == '<' {
				j++
			}
			for j < len(runes) && (runes[j] == ' ' || runes[j] == '\t') {
				j++
			}
			start := j
			for j < len(runes) {
				c := runes[j]
				if c == '\\' && posixEscapes && j+1 < len(runes) {
					j += 2
					continue
				}
				if isSpace(c) || c == ';' || c == '|' || c == '&' || c == '<' || c == '>' || c == '(' || c == ')' {
					break
				}
				if c == '\'' {
					j++
					for j < len(runes) && runes[j] != '\'' {
						j++
					}
					if j < len(runes) {
						j++
					}
					continue
				}
				if c == '"' {
					j++
					for j < len(runes) && runes[j] != '"' {
						if runes[j] == '\\' && posixEscapes && j+1 < len(runes) {
							j += 2
							continue
						}
						if posixEscapes {
							if endIdx, ok := skipBacktickSub(runes, j); ok {
								j = endIdx
								continue
							}
						} else if runes[j] == '`' {
							if j+1 < len(runes) {
								j++
							}
							j++
							continue
						}
						if endIdx, ok := skipDollarBraceMemo(runes, j, 0, true, memo); ok {
							j = endIdx
							continue
						}
						if _, endIdx, ok := dollarParenAtMemo(runes, j, 0, memo); ok {
							j = endIdx
							continue
						}
						j++
					}
					if j < len(runes) {
						j++
					}
					continue
				}
				if posixEscapes {
					if endIdx, ok := skipAnsiCString(runes, j); ok {
						j = endIdx
						continue
					}
				}
				if posixEscapes {
					if endIdx, ok := skipBacktickSub(runes, j); ok {
						j = endIdx
						continue
					}
				} else if c == '`' {
					if j+1 < len(runes) {
						j++
					}
					j++
					continue
				}
				if endIdx, ok := skipDollarBraceMemo(runes, j, 0, true, memo); ok {
					j = endIdx
					continue
				}
				if _, endIdx, ok := dollarParenAtMemo(runes, j, 0, memo); ok {
					j = endIdx
					continue
				}
				j++
			}
			rawWord := string(runes[start:j])
			if rawWord != "" {
				decodePOSIX := posixEscapes || strings.Contains(rawWord, "$'")
				payload := strings.TrimSpace(strings.Join(tokenizeShellArgsWithEscapes(rawWord, decodePOSIX), " "))
				if payload == "" {
					payload = unquoteHereString(rawWord)
				}
				if payload != "" {
					out = append(out, payload)
				}
			}
			i = j
			continue
		}

		i++
	}
	return out
}

// expandPowerShellNewlineEscapes converts PowerShell `n, `r, and `t escape
// sequences to real newlines, carriage returns, and tabs. Inside "..." double
// quotes a single
// quote stays literal and `" / `' escape the following quote; inside '...' single
// quotes all text is copied unchanged.
func expandPowerShellNewlineEscapes(command string) string {
	runes := []rune(command)
	var out strings.Builder
	out.Grow(len(runes))

	inSingle := false
	inDouble := false
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if inSingle {
			out.WriteRune(ch)
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch ch {
			case '"':
				inDouble = false
				out.WriteRune(ch)
			case '`':
				if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\'' || runes[i+1] == '`') {
					out.WriteRune(runes[i+1])
					i++
					continue
				}
				if i+1 < len(runes) && (runes[i+1] == 'n' || runes[i+1] == 'N') {
					out.WriteString("\n")
					i++
					continue
				}
				if i+1 < len(runes) && (runes[i+1] == 'r' || runes[i+1] == 'R') {
					out.WriteString("\r")
					i++
					continue
				}
				if i+1 < len(runes) && (runes[i+1] == 't' || runes[i+1] == 'T') {
					out.WriteString("\t")
					i++
					continue
				}
				out.WriteRune(ch)
			default:
				out.WriteRune(ch)
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			out.WriteRune(ch)
			continue
		}
		if ch == '"' {
			inDouble = true
			out.WriteRune(ch)
			continue
		}
		if ch == '`' {
			if i+1 < len(runes) && runes[i+1] == '`' {
				out.WriteString("``")
				i++
				continue
			}
			if i+1 < len(runes) && (runes[i+1] == 'n' || runes[i+1] == 'N') {
				out.WriteString("\n")
				i++
				continue
			}
			if i+1 < len(runes) && (runes[i+1] == 'r' || runes[i+1] == 'R') {
				out.WriteString("\r")
				i++
				continue
			}
			if i+1 < len(runes) && (runes[i+1] == 't' || runes[i+1] == 'T') {
				out.WriteString("\t")
				i++
				continue
			}
		}
		out.WriteRune(ch)
	}

	return out.String()
}

// stripCmdCarets removes CMD caret escapes outside "..." double quotes. A `^^`
// pair collapses to a single `^`, `^"` emits a literal space, `^` before a
// newline is a line continuation and is dropped, and a `^` before any other rune
// is dropped so obfuscated tokens such as `pc^apsule` collapse to `pcapsule`.
func stripCmdCarets(command string) string {
	runes := []rune(command)
	var out strings.Builder
	out.Grow(len(runes))

	inDouble := false
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if inDouble {
			out.WriteRune(ch)
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '"' {
			inDouble = true
			out.WriteRune(ch)
			continue
		}
		if ch == '^' {
			if i+1 < len(runes) && runes[i+1] == '^' {
				out.WriteRune('^')
				i++
				continue
			}
			if i+1 < len(runes) && runes[i+1] == '"' {
				out.WriteRune(' ')
				i++
				continue
			}
			if i+1 < len(runes) && runes[i+1] == '\r' && i+2 < len(runes) && runes[i+2] == '\n' {
				// `^` CRLF line continuation: drop the caret, CR, and LF.
				i += 2
				continue
			}
			if i+1 < len(runes) && (runes[i+1] == '\n' || runes[i+1] == '\r') {
				// `^` line continuation: drop the caret and the newline.
				i++
				continue
			}
			if i+1 < len(runes) {
				out.WriteRune(runes[i+1])
				i++
				continue
			}
			continue
		}
		out.WriteRune(ch)
	}

	return out.String()
}

// stripPowerShellBackticks removes PowerShell escape backticks so obfuscated
// paths and verbs such as `pcapsule pro`mote` collapse to their real form.
//
// A backtick at the end of a line is PowerShell's line continuation; those are
// replaced with a single space before any remaining backticks are stripped so
// the joined tokens stay separated.
func stripPowerShellBackticks(command string) string {
	command = strings.ReplaceAll(command, "`\r\n", " ")
	command = strings.ReplaceAll(command, "`\n", " ")
	return strings.ReplaceAll(command, "`", "")
}

// stripPowerShellEscapedQuotes flattens PowerShell payloads whose quoting has
// been parity-flipped by escape backticks in a single left-to-right pass.
//
// Line-continuation backticks (`\r\n and `\n) become a single space. An
// escaped backtick (“) becomes a single space so a following closing quote is
// never consumed and quote parity is preserved. An escaped quote (`" or `') is
// removed entirely. Any other backtick escapes the following rune, which is
// written without the backtick.
func stripPowerShellEscapedQuotes(command string) string {
	runes := []rune(command)
	var out strings.Builder
	out.Grow(len(runes))

	for i := 0; i < len(runes); i++ {
		if runes[i] != '`' {
			out.WriteRune(runes[i])
			continue
		}
		if i+1 < len(runes) && runes[i+1] == '\r' && i+2 < len(runes) && runes[i+2] == '\n' {
			out.WriteString(" ")
			i += 2
			continue
		}
		if i+1 < len(runes) && runes[i+1] == '\n' {
			out.WriteString(" ")
			i++
			continue
		}
		if i+1 < len(runes) && runes[i+1] == '`' {
			out.WriteString(" ")
			i++
			continue
		}
		if i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\'') {
			i++
			continue
		}
		if i+1 < len(runes) {
			out.WriteRune(runes[i+1])
			i++
			continue
		}
	}

	return out.String()
}

// stripPOSIXLineContinuations removes POSIX backslash-newline continuations
// outside single quotes. A backslash followed by `\r\n` or `\n` is omitted
// entirely, joining the surrounding tokens (`p\\\ncapsule` -> `pcapsule`).
func stripPOSIXLineContinuations(s string) string {
	runes := []rune(s)
	var out strings.Builder
	out.Grow(len(runes))

	inSingle := false
	inDouble := false
	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		if inSingle {
			out.WriteRune(ch)
			if ch == '\'' {
				inSingle = false
			}
			continue
		}

		if inDouble {
			if ch == '\\' {
				if i+1 < len(runes) && runes[i+1] == '\r' && i+2 < len(runes) && runes[i+2] == '\n' {
					i += 2
					continue
				}
				if i+1 < len(runes) && runes[i+1] == '\n' {
					i++
					continue
				}
				if i+1 < len(runes) && (runes[i+1] == '\\' || runes[i+1] == '"' || runes[i+1] == '$' || runes[i+1] == '`') {
					out.WriteRune(ch)
					out.WriteRune(runes[i+1])
					i++
					continue
				}
				out.WriteRune(ch)
				continue
			}
			out.WriteRune(ch)
			if ch == '"' {
				inDouble = false
			}
			continue
		}

		if ch == '\'' {
			inSingle = true
			out.WriteRune(ch)
			continue
		}

		if ch == '"' {
			inDouble = true
			out.WriteRune(ch)
			continue
		}

		if ch == '$' {
			if endIdx, ok := skipAnsiCString(runes, i); ok {
				out.WriteString(string(runes[i:endIdx]))
				i = endIdx - 1
				continue
			}
		}

		if ch == '\\' {
			if i+1 < len(runes) && runes[i+1] == '\r' && i+2 < len(runes) && runes[i+2] == '\n' {
				i += 2
				continue
			}
			if i+1 < len(runes) && runes[i+1] == '\n' {
				i++
				continue
			}
			if i+1 < len(runes) {
				out.WriteRune(ch)
				out.WriteRune(runes[i+1])
				i++
				continue
			}
		}

		out.WriteRune(ch)
	}

	return out.String()
}
