// Copyright 2026 anti-cheat-scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package elixirast

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxInterpDepth = 128

// operators is ordered longest-first so greedy prefix matching always wins.
var operators = []string{
	// 3-char operators.
	"...", "===", "!==", "&&&", "|||", "~~~", "<<<", ">>>", "^^^",
	"<~>", "~>>", "<<~", "<|>",
	// 2-char operators.
	"==", "!=", "<=", ">=", "<>", "++", "--", "->", "=>", "<-", "|>", "=~",
	"&&", "||", "..", "::", "//", "<<", ">>", "<~", "~>", `\\`, "**",
	// 1-char operators.
	"+", "-", "*", "/", "=", "<", ">", "|", "&", "!", "^", "@", ".", ":", "~", `\`, "?",
}

// operatorAtoms lists operator names allowed immediately after ':' as atoms.
var operatorAtoms = []string{
	// 4-char special forms.
	"<<>>",
	// 3-char forms and operators.
	"%{}", "...", "===", "!==", "&&&", "|||", "~~~", "<<<", ">>>", "^^^",
	"<~>", "~>>", "<<~", "<|>",
	// 2-char forms and operators.
	"{}", "==", "!=", "<=", ">=", "<>", "++", "--", "->", "=>", "<-", "|>", "=~",
	"&&", "||", "..", "::", "//", "<<", ">>", "<~", "~>", `\\`, "**",
	// 1-char operators.
	"+", "-", "*", "/", "=", "<", ">", "|", "&", "!", "^", "@", ".", "~", "%",
}

type lexer struct {
	src         string
	pos         int
	line        int
	col         int
	tokens      []Token
	errors      []ParseError
	interpDepth int
}

// Tokenize lexes an Elixir source string into a slice of tokens and any lexical
// errors encountered. The returned token slice always terminates with TokEOF.
func Tokenize(src string) ([]Token, []ParseError) {
	l := &lexer{
		src:  src,
		line: 1,
		col:  1,
	}

	for !l.eof() {
		l.skipWhitespaceAndComments()
		if l.eof() {
			break
		}
		l.scanToken()
	}

	l.tokens = append(l.tokens, Token{
		Kind: TokEOF,
		Span: Span{
			StartByte: l.pos,
			EndByte:   l.pos,
			Line:      l.line,
			Column:    l.col,
		},
	})
	return l.tokens, l.errors
}

func (l *lexer) eof() bool {
	return l.pos >= len(l.src)
}

func (l *lexer) peek() (rune, int) {
	if l.eof() {
		return utf8.RuneError, 0
	}
	return utf8.DecodeRuneInString(l.src[l.pos:])
}

func (l *lexer) peekAt(byteOffset int) (rune, int) {
	idx := l.pos + byteOffset
	if idx < 0 || idx >= len(l.src) {
		return utf8.RuneError, 0
	}
	return utf8.DecodeRuneInString(l.src[idx:])
}

func (l *lexer) hasPrefix(prefix string) bool {
	return strings.HasPrefix(l.src[l.pos:], prefix)
}

func (l *lexer) advance() rune {
	r, size := utf8.DecodeRuneInString(l.src[l.pos:])
	l.pos += size
	if r == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return r
}

func (l *lexer) advanceBytes(n int) {
	target := l.pos + n
	if target > len(l.src) {
		target = len(l.src)
	}
	for l.pos < target {
		l.advance()
	}
}

func (l *lexer) curSpanStart() (bytePos, line, col int) {
	return l.pos, l.line, l.col
}

func (l *lexer) emit(kind TokenKind, value string, startByte, startLine, startCol int) {
	l.tokens = append(l.tokens, Token{
		Kind:  kind,
		Value: value,
		Span: Span{
			StartByte: startByte,
			EndByte:   l.pos,
			Line:      startLine,
			Column:    startCol,
		},
	})
}

func (l *lexer) addError(msg string, startByte, startLine, startCol int) {
	l.errors = append(l.errors, ParseError{
		Message: msg,
		Span: Span{
			StartByte: startByte,
			EndByte:   l.pos,
			Line:      startLine,
			Column:    startCol,
		},
	})
}

func (l *lexer) prevIsDot() bool {
	if len(l.tokens) == 0 {
		return false
	}
	prev := l.tokens[len(l.tokens)-1]
	return prev.Kind == TokOp && prev.Value == "."
}

func (l *lexer) skipWhitespaceAndComments() {
	for !l.eof() {
		r, size := l.peek()
		// Preserve \r\n and \n so scanToken emits TokNewline.
		if r == '\n' || (r == '\r' && l.hasPrefix("\r\n")) {
			return
		}
		if r == '#' {
			for !l.eof() {
				cr, _ := l.peek()
				if cr == '\n' || (cr == '\r' && l.hasPrefix("\r\n")) {
					break
				}
				l.advance()
			}
			continue
		}
		// Line continuation: backslash followed immediately by newline.
		if r == '\\' {
			if l.hasPrefix("\\\r\n") {
				l.advanceBytes(3)
				continue
			}
			if l.hasPrefix("\\\n") {
				l.advanceBytes(2)
				continue
			}
		}
		if size > 0 && unicode.IsSpace(r) {
			l.advance()
			continue
		}
		return
	}
}

func (l *lexer) scanToken() {
	startByte, startLine, startCol := l.curSpanStart()
	r, _ := l.peek()

	if l.scanDelimiter(r, startByte, startLine, startCol) {
		return
	}

	switch {
	case r == '"':
		l.scanQuoted(TokString, '"', `"""`, "string", startByte, startLine, startCol)
	case r == '\'':
		l.scanQuoted(TokCharlist, '\'', "'''", "charlist", startByte, startLine, startCol)
	case r == '~' && l.startsSigil():
		l.scanSigil(startByte, startLine, startCol)
	case r == ':':
		l.scanColonOrAtom(startByte, startLine, startCol)
	case r == '?' && l.startsCodepoint():
		l.scanCodepoint(startByte, startLine, startCol)
	case isASCIIDigit(r):
		l.scanNumber(startByte, startLine, startCol)
	case isASCIIUpper(r):
		l.scanAlias(startByte, startLine, startCol)
	case isIdentStart(r):
		l.scanIdentOrKeyword(startByte, startLine, startCol)
	case l.scanOp(startByte, startLine, startCol):
	default:
		l.advance()
		l.addError(fmt.Sprintf("unexpected character %q", r), startByte, startLine, startCol)
	}
}

func (l *lexer) scanDelimiter(r rune, startByte, startLine, startCol int) bool {
	switch r {
	case '\r':
		if l.hasPrefix("\r\n") {
			l.advanceBytes(2)
			l.emit(TokNewline, "\n", startByte, startLine, startCol)
			return true
		}
		return false
	case '\n':
		l.advance()
		l.emit(TokNewline, "\n", startByte, startLine, startCol)
	case '(':
		l.advance()
		l.emit(TokLParen, "(", startByte, startLine, startCol)
	case ')':
		l.advance()
		l.emit(TokRParen, ")", startByte, startLine, startCol)
	case '[':
		l.advance()
		l.emit(TokLBracket, "[", startByte, startLine, startCol)
	case ']':
		l.advance()
		l.emit(TokRBracket, "]", startByte, startLine, startCol)
	case '{':
		l.advance()
		l.emit(TokLBrace, "{", startByte, startLine, startCol)
	case '}':
		l.advance()
		l.emit(TokRBrace, "}", startByte, startLine, startCol)
	case '%':
		l.advance()
		l.emit(TokPercent, "%", startByte, startLine, startCol)
	case ',':
		l.advance()
		l.emit(TokComma, ",", startByte, startLine, startCol)
	case ';':
		l.advance()
		l.emit(TokSemi, ";", startByte, startLine, startCol)
	default:
		return false
	}
	return true
}

func (l *lexer) scanQuoted(
	kind TokenKind,
	singleDelim rune,
	heredocDelim string,
	label string,
	startByte, startLine, startCol int,
) {
	isHeredoc := l.hasPrefix(heredocDelim)
	closeSeq := string(singleDelim)
	if isHeredoc {
		closeSeq = heredocDelim
		l.advanceBytes(len(heredocDelim))
	} else {
		l.advance()
	}

	contentStart := l.pos
	closed, contentEnd, errMsg := l.scanDelimited(closeSeq, true)
	if !closed {
		if errMsg == "" {
			if isHeredoc {
				errMsg = "unterminated heredoc " + label
			} else {
				errMsg = "unterminated " + label + " literal"
			}
		}
		l.addError(errMsg, startByte, startLine, startCol)
		l.emit(kind, l.src[contentStart:contentEnd], startByte, startLine, startCol)
		return
	}

	val := l.src[contentStart:contentEnd]
	// Single-line quoted string or charlist immediately followed by ':' (not '::') is a keyword key.
	if !isHeredoc && l.hasPrefix(":") && !l.hasPrefix("::") {
		l.advance()
		l.emit(TokKwKey, val, startByte, startLine, startCol)
		return
	}
	l.emit(kind, val, startByte, startLine, startCol)
}

func (l *lexer) startsSigil() bool {
	if len(l.src)-l.pos < 2 {
		return false
	}
	next, _ := l.peekAt(1)
	return isASCIIAlpha(next)
}

func (l *lexer) scanSigil(startByte, startLine, startCol int) {
	l.advance() // '~'
	name := l.advance()
	interpolate := unicode.IsLower(name)

	if l.eof() {
		l.addError(fmt.Sprintf("unterminated sigil ~%c", name), startByte, startLine, startCol)
		return
	}

	closeSeq, ok := l.consumeSigilOpen()
	if !ok {
		r, _ := l.peek()
		l.addError(fmt.Sprintf("invalid sigil delimiter %q for ~%c", r, name), startByte, startLine, startCol)
		return
	}

	contentStart := l.pos
	closed, contentEnd, errMsg := l.scanDelimited(closeSeq, interpolate)
	val := l.src[contentStart:contentEnd]
	if !closed {
		if errMsg == "" {
			errMsg = fmt.Sprintf("unterminated sigil ~%c", name)
		}
		l.addError(errMsg, startByte, startLine, startCol)
		l.tokens = append(l.tokens, Token{
			Kind:      TokSigil,
			Value:     val,
			SigilName: name,
			Span: Span{
				StartByte: startByte,
				EndByte:   l.pos,
				Line:      startLine,
				Column:    startCol,
			},
		})
		return
	}

	modsStart := l.pos
	for !l.eof() {
		mr, _ := l.peek()
		if !isASCIIAlpha(mr) {
			break
		}
		l.advance()
	}
	mods := l.src[modsStart:l.pos]

	l.tokens = append(l.tokens, Token{
		Kind:      TokSigil,
		Value:     val,
		SigilName: name,
		SigilMods: mods,
		Span: Span{
			StartByte: startByte,
			EndByte:   l.pos,
			Line:      startLine,
			Column:    startCol,
		},
	})
}

func (l *lexer) consumeSigilOpen() (string, bool) {
	if l.hasPrefix(`"""`) {
		l.advanceBytes(3)
		return `"""`, true
	}
	if l.hasPrefix("'''") {
		l.advanceBytes(3)
		return "'''", true
	}
	r, _ := l.peek()
	closeRune, ok := sigilCloseDelim(r)
	if !ok {
		return "", false
	}
	l.advance()
	return string(closeRune), true
}

func sigilCloseDelim(open rune) (rune, bool) {
	switch open {
	case '(':
		return ')', true
	case '[':
		return ']', true
	case '{':
		return '}', true
	case '<':
		return '>', true
	case '/', '|', '"', '\'':
		return open, true
	default:
		return 0, false
	}
}

// scanDelimited advances from inside a string, charlist, quoted atom, or sigil
// until closeSeq is matched (respecting backslash escapes and optional #{...}
// interpolation). It returns (closed, contentEndByte, errMsg).
func (l *lexer) scanDelimited(closeSeq string, interpolate bool) (bool, int, string) {
	for !l.eof() {
		if l.hasPrefix(closeSeq) {
			contentEnd := l.pos
			l.advanceBytes(len(closeSeq))
			return true, contentEnd, ""
		}

		r, _ := l.peek()
		if r == '\\' {
			l.advance()
			if l.eof() {
				return false, l.pos, ""
			}
			l.advance()
			continue
		}

		if interpolate && l.hasPrefix("#{") {
			l.advanceBytes(2)
			ok, errMsg := l.scanInterpolation()
			if !ok {
				return false, l.pos, errMsg
			}
			continue
		}

		l.advance()
	}
	return false, l.pos, ""
}

// scanInterpolation skips the body of a #{...} interpolation after '#{' has
// been consumed, tracking nested braces, strings, charlists, sigils, quoted
// atoms, codepoint literals, escapes, and comments.
func (l *lexer) scanInterpolation() (bool, string) {
	if l.interpDepth >= maxInterpDepth {
		return false, "interpolation nesting depth exceeded"
	}
	l.interpDepth++
	defer func() { l.interpDepth-- }()

	depth := 1
	for !l.eof() {
		r, _ := l.peek()
		switch {
		case r == '}':
			l.advance()
			depth--
			if depth == 0 {
				return true, ""
			}
		case r == '{':
			l.advance()
			depth++
		case r == '#':
			l.skipLineComment()
		case r == '"':
			if !l.skipNestedQuoted('"', `"""`) {
				return false, "unterminated string literal in interpolation"
			}
		case r == '\'':
			if !l.skipNestedQuoted('\'', "'''") {
				return false, "unterminated charlist literal in interpolation"
			}
		case r == '~' && l.startsSigil():
			if !l.skipNestedSigil() {
				return false, "unterminated sigil in interpolation"
			}
		case r == ':' && (l.hasPrefix(`:"`) || l.hasPrefix(`:'`)):
			l.advance()
			qr, _ := l.peek()
			l.advance()
			if closed, _, errMsg := l.scanDelimited(string(qr), true); !closed {
				if errMsg != "" {
					return false, errMsg
				}
				return false, "unterminated quoted atom in interpolation"
			}
		case r == '?' && l.startsCodepoint():
			l.consumeCodepoint()
		case r == '\\':
			l.advance()
			if !l.eof() {
				l.advance()
			}
		default:
			l.advance()
		}
	}
	return false, "unterminated string interpolation"
}

func (l *lexer) skipLineComment() {
	for !l.eof() {
		r, _ := l.peek()
		if r == '\n' || (r == '\r' && l.hasPrefix("\r\n")) {
			return
		}
		l.advance()
	}
}

func (l *lexer) skipNestedQuoted(singleDelim rune, heredocDelim string) bool {
	closeSeq := string(singleDelim)
	if l.hasPrefix(heredocDelim) {
		closeSeq = heredocDelim
		l.advanceBytes(len(heredocDelim))
	} else {
		l.advance()
	}
	closed, _, _ := l.scanDelimited(closeSeq, true)
	return closed
}

func (l *lexer) skipNestedSigil() bool {
	l.advance() // '~'
	name := l.advance()
	interpolate := unicode.IsLower(name)
	closeSeq, ok := l.consumeSigilOpen()
	if !ok {
		return true
	}
	closed, _, _ := l.scanDelimited(closeSeq, interpolate)
	return closed
}

func (l *lexer) scanColonOrAtom(startByte, startLine, startCol int) {
	// '::' is an operator, never an atom.
	if l.hasPrefix("::") {
		l.advanceBytes(2)
		l.emit(TokOp, "::", startByte, startLine, startCol)
		return
	}

	if l.hasPrefix(`:"`) || l.hasPrefix(`:'`) {
		l.advance() // ':'
		qr, _ := l.peek()
		l.advance()
		contentStart := l.pos
		closed, contentEnd, errMsg := l.scanDelimited(string(qr), true)
		if !closed {
			if errMsg == "" {
				errMsg = "unterminated quoted atom"
			}
			l.addError(errMsg, startByte, startLine, startCol)
		}
		l.emit(TokAtom, l.src[contentStart:contentEnd], startByte, startLine, startCol)
		return
	}

	if len(l.src)-l.pos > 1 {
		next, _ := l.peekAt(1)
		if isIdentStart(next) || isASCIIUpper(next) {
			l.advance() // ':'
			nameStart := l.pos
			l.consumeAtomName()
			l.emit(TokAtom, l.src[nameStart:l.pos], startByte, startLine, startCol)
			return
		}
		for _, opAtom := range operatorAtoms {
			if strings.HasPrefix(l.src[l.pos+1:], opAtom) {
				l.advanceBytes(1 + len(opAtom))
				l.emit(TokAtom, opAtom, startByte, startLine, startCol)
				return
			}
		}
	}

	l.advance()
	l.emit(TokOp, ":", startByte, startLine, startCol)
}

func (l *lexer) consumeAtomName() {
	for !l.eof() {
		r, _ := l.peek()
		if isIdentPart(r) || r == '@' {
			l.advance()
			continue
		}
		break
	}
	if !l.eof() {
		r, _ := l.peek()
		if r == '?' || r == '!' {
			l.advance()
		}
	}
}

func (l *lexer) startsCodepoint() bool {
	if len(l.src)-l.pos < 2 {
		return false
	}
	next, _ := l.peekAt(1)
	return !unicode.IsSpace(next)
}

func (l *lexer) consumeCodepoint() {
	l.advance() // '?'
	if l.eof() {
		return
	}
	r := l.advance()
	if r == '\\' && !l.eof() {
		l.advance()
	}
}

func (l *lexer) scanCodepoint(startByte, startLine, startCol int) {
	l.consumeCodepoint()
	l.emit(TokInt, l.src[startByte:l.pos], startByte, startLine, startCol)
}

func (l *lexer) scanNumber(startByte, startLine, startCol int) {
	if l.hasPrefix("0x") || l.hasPrefix("0X") {
		l.scanBasedInt(isHexDigit, "hexadecimal", startByte, startLine, startCol)
		return
	}
	if l.hasPrefix("0b") || l.hasPrefix("0B") {
		l.scanBasedInt(isBinDigit, "binary", startByte, startLine, startCol)
		return
	}
	if l.hasPrefix("0o") || l.hasPrefix("0O") {
		l.scanBasedInt(isOctDigit, "octal", startByte, startLine, startCol)
		return
	}

	l.consumeDigits(isASCIIDigit)
	isFloat := false

	// Only treat '.' as a decimal point when followed by a digit, never swallowing '..'.
	if l.hasPrefix(".") && len(l.src)-l.pos > 1 {
		next, _ := l.peekAt(1)
		if isASCIIDigit(next) {
			isFloat = true
			l.advance() // '.'
			l.consumeDigits(isASCIIDigit)
		}
	}

	if l.startsExponent() {
		isFloat = true
		l.advance() // 'e' or 'E'
		if !l.eof() {
			sr, _ := l.peek()
			if sr == '+' || sr == '-' {
				l.advance()
			}
		}
		l.consumeDigits(isASCIIDigit)
	}

	kind := TokInt
	if isFloat {
		kind = TokFloat
	}
	l.emit(kind, l.src[startByte:l.pos], startByte, startLine, startCol)
}

func (l *lexer) scanBasedInt(pred func(rune) bool, baseName string, startByte, startLine, startCol int) {
	l.advanceBytes(2) // '0x', '0b', or '0o'
	digitStart := l.pos
	l.consumeDigits(pred)
	if l.pos == digitStart {
		l.addError("invalid "+baseName+" integer literal", startByte, startLine, startCol)
	}
	l.emit(TokInt, l.src[startByte:l.pos], startByte, startLine, startCol)
}

func (l *lexer) consumeDigits(pred func(rune) bool) {
	for !l.eof() {
		r, _ := l.peek()
		if pred(r) || r == '_' {
			l.advance()
			continue
		}
		break
	}
}

func (l *lexer) startsExponent() bool {
	if l.eof() {
		return false
	}
	r, _ := l.peek()
	if r != 'e' && r != 'E' {
		return false
	}
	if len(l.src)-l.pos < 2 {
		return false
	}
	next, size := l.peekAt(1)
	if isASCIIDigit(next) {
		return true
	}
	if (next == '+' || next == '-') && len(l.src)-l.pos > 1+size {
		after, _ := l.peekAt(1 + size)
		return isASCIIDigit(after)
	}
	return false
}

func (l *lexer) scanAlias(startByte, startLine, startCol int) {
	for !l.eof() {
		r, _ := l.peek()
		if isASCIIAlpha(r) || isASCIIDigit(r) || r == '_' {
			l.advance()
			continue
		}
		break
	}
	l.emit(TokAlias, l.src[startByte:l.pos], startByte, startLine, startCol)
}

func (l *lexer) scanIdentOrKeyword(startByte, startLine, startCol int) {
	afterDot := l.prevIsDot()
	for !l.eof() {
		r, _ := l.peek()
		if isIdentPart(r) {
			l.advance()
			continue
		}
		break
	}
	if !l.eof() {
		r, _ := l.peek()
		if r == '?' || r == '!' {
			l.advance()
		}
	}

	word := l.src[startByte:l.pos]
	if l.hasPrefix(":") && !l.hasPrefix("::") {
		l.advance() // ':'
		l.emit(TokKwKey, word, startByte, startLine, startCol)
		return
	}
	if !afterDot && isKeyword(word) {
		l.emit(TokKeyword, word, startByte, startLine, startCol)
		return
	}
	l.emit(TokIdent, word, startByte, startLine, startCol)
}

func (l *lexer) scanOp(startByte, startLine, startCol int) bool {
	for _, op := range operators {
		if l.hasPrefix(op) {
			l.advanceBytes(len(op))
			l.emit(TokOp, op, startByte, startLine, startCol)
			return true
		}
	}
	return false
}

func isKeyword(word string) bool {
	switch word {
	case "after", "alias", "and", "case", "catch", "cond",
		"def", "defdelegate", "defexception", "defguard", "defguardp",
		"defimpl", "defmacro", "defmacrop", "defmodule", "defoverridable",
		"defp", "defprotocol", "defstruct",
		"do", "else", "end", "false", "fn", "for", "if", "import", "in",
		"nil", "not", "or", "quote", "raise", "receive", "require",
		"reraise", "rescue", "throw", "true", "try", "unless", "unquote",
		"unquote_splicing", "use", "when", "with":
		return true
	default:
		return false
	}
}

func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isHexDigit(r rune) bool {
	return isASCIIDigit(r) || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func isBinDigit(r rune) bool {
	return r == '0' || r == '1'
}

func isOctDigit(r rune) bool {
	return r >= '0' && r <= '7'
}

func isASCIIUpper(r rune) bool {
	return r >= 'A' && r <= 'Z'
}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || isASCIIUpper(r)
}

func isIdentStart(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r > utf8.RuneSelf && unicode.IsLetter(r))
}

func isIdentPart(r rune) bool {
	return isIdentStart(r) || isASCIIUpper(r) || isASCIIDigit(r) || (r > utf8.RuneSelf && unicode.IsDigit(r))
}
