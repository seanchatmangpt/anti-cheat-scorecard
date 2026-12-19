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

// Package elixirast provides a dependency-free Elixir lexer, AST types, and
// parser for anti-cheat analysis.
package elixirast

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Span records a half-open UTF-8 byte range and its 1-based start location.
type Span struct {
	StartByte int
	EndByte   int
	Line      int
	Column    int
}

// TokenKind classifies a lexical token produced by Tokenize.
type TokenKind int

const (
	// TokKeyword is an Elixir reserved keyword or special form.
	TokKeyword TokenKind = iota
	// TokIdent is a lowercase/underscore identifier.
	TokIdent
	// TokAlias is an uppercase-leading module alias segment.
	TokAlias
	// TokAtom is an atom literal without its leading colon.
	TokAtom
	// TokKwKey is a keyword list key without its trailing colon.
	TokKwKey
	// TokString is a double-quoted or triple-double-quoted string literal.
	TokString
	// TokCharlist is a single-quoted or triple-single-quoted charlist literal.
	TokCharlist
	// TokSigil is a sigil literal (~r, ~s, ~w, ~c, uppercase variants, etc.).
	TokSigil
	// TokInt is an integer literal (decimal, hex, binary, octal, or codepoint).
	TokInt
	// TokFloat is a floating-point literal.
	TokFloat
	// TokOp is an operator token.
	TokOp
	// TokLParen is '('.
	TokLParen
	// TokRParen is ')'.
	TokRParen
	// TokLBracket is '['.
	TokLBracket
	// TokRBracket is ']'.
	TokRBracket
	// TokLBrace is '{'.
	TokLBrace
	// TokRBrace is '}'.
	TokRBrace
	// TokPercent is '%'.
	TokPercent
	// TokComma is ','.
	TokComma
	// TokSemi is ';'.
	TokSemi
	// TokNewline is a line break token.
	TokNewline
	// TokEOF marks the end of the token stream.
	TokEOF
)

// String returns a human-readable name for the token kind.
func (k TokenKind) String() string {
	switch k {
	case TokKeyword:
		return "Keyword"
	case TokIdent:
		return "Ident"
	case TokAlias:
		return "Alias"
	case TokAtom:
		return "Atom"
	case TokKwKey:
		return "KwKey"
	case TokString:
		return "String"
	case TokCharlist:
		return "Charlist"
	case TokSigil:
		return "Sigil"
	case TokInt:
		return "Int"
	case TokFloat:
		return "Float"
	case TokOp:
		return "Op"
	case TokLParen:
		return "LParen"
	case TokRParen:
		return "RParen"
	case TokLBracket:
		return "LBracket"
	case TokRBracket:
		return "RBracket"
	case TokLBrace:
		return "LBrace"
	case TokRBrace:
		return "RBrace"
	case TokPercent:
		return "Percent"
	case TokComma:
		return "Comma"
	case TokSemi:
		return "Semi"
	case TokNewline:
		return "Newline"
	case TokEOF:
		return "EOF"
	default:
		return fmt.Sprintf("TokenKind(%d)", int(k))
	}
}

// Token is a single lexical token emitted by Tokenize.
type Token struct {
	Kind      TokenKind
	Value     string
	SigilName rune
	SigilMods string
	Span      Span
}

// ParseError reports a lexical or syntactic error with its source span.
type ParseError struct {
	Message string
	Span    Span
}

// Error formats the parse error with its 1-based line and column.
func (e ParseError) Error() string {
	return fmt.Sprintf("%d:%d: %s", e.Span.Line, e.Span.Column, e.Message)
}

// Attr represents a module attribute such as @doc or @moduledoc.
type Attr struct {
	Name     string
	RawValue string
	Span     Span
}

// Call represents a function or macro invocation.
type Call struct {
	Receiver   string
	Name       string
	ArgsRaw    []string
	HasDoBlock bool
	Span       Span
}

// Clause represents a pattern-matching clause (rescue, catch, else, case, etc.).
type Clause struct {
	Kind     string
	Pattern  string
	BodyText string
	Span     Span
}

// FuncDef represents a def/defp/defmacro/defmacrop/defguard/defguardp definition.
type FuncDef struct {
	Kind        string
	Name        string
	Arity       int
	ArgsRaw     []string
	GuardRaw    string
	BodyText    string
	Calls       []Call
	Rescues     []Clause
	Catches     []Clause
	ElseClauses []Clause
	Span        Span
}

// ModuleDef represents a defmodule definition and its contained elements.
type ModuleDef struct {
	Name          string
	Attrs         []Attr
	Funcs         []FuncDef
	Calls         []Call
	Clauses       []Clause
	NestedModules []ModuleDef
	Span          Span
}

// AST is the parsed representation of a single Elixir source file.
type AST struct {
	FilePath        string
	Modules         []ModuleDef
	TopLevelFuncs   []FuncDef
	TopLevelCalls   []Call
	TopLevelClauses []Clause
	Attrs           []Attr
	Errors          []ParseError
}

// TokenDisplay returns a readable Elixir-syntax rendering of tok.
func TokenDisplay(tok Token) string {
	switch tok.Kind {
	case TokKeyword, TokIdent, TokAlias, TokInt, TokFloat, TokOp:
		return tok.Value
	case TokAtom:
		return ":" + tok.Value
	case TokKwKey:
		return tok.Value + ":"
	case TokString:
		return `"` + tok.Value + `"`
	case TokCharlist:
		return `'` + tok.Value + `'`
	case TokSigil:
		return fmt.Sprintf("~%c\"%s\"%s", tok.SigilName, tok.Value, tok.SigilMods)
	case TokLParen:
		return "("
	case TokRParen:
		return ")"
	case TokLBracket:
		return "["
	case TokRBracket:
		return "]"
	case TokLBrace:
		return "{"
	case TokRBrace:
		return "}"
	case TokPercent:
		return "%"
	case TokComma:
		return ","
	case TokSemi:
		return ";"
	case TokNewline:
		return "\n"
	case TokEOF:
		return ""
	default:
		return tok.Value
	}
}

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

const maxParseDepth = 512

var defKeywords = map[string]bool{
	"def":         true,
	"defp":        true,
	"defmacro":    true,
	"defmacrop":   true,
	"defguard":    true,
	"defguardp":   true,
	"defdelegate": true,
}

var controlBlockKeywords = map[string]bool{
	"try":     true,
	"case":    true,
	"cond":    true,
	"with":    true,
	"if":      true,
	"unless":  true,
	"receive": true,
	"for":     true,
}

var sectionKeywords = map[string]bool{
	"rescue": true,
	"catch":  true,
	"after":  true,
	"else":   true,
}

var parenlessCallKeywords = map[string]bool{
	"use":             true,
	"import":          true,
	"alias":           true,
	"require":         true,
	"raise":           true,
	"reraise":         true,
	"throw":           true,
	"assert":          true,
	"assert_raise":    true,
	"assert_receive":  true,
	"assert_received": true,
	"refute":          true,
	"refute_receive":  true,
	"refute_received": true,
	"apply":           true,
	"test":            true,
	"setup":           true,
	"setup_all":       true,
	"on_exit":         true,
	"describe":        true,
	"quote":           true,
	"defstruct":       true,
	"defexception":    true,
}

var docAttrs = map[string]bool{
	"doc":       true,
	"moduledoc": true,
	"typedoc":   true,
	"shortdoc":  true,
}

var continuationOps = map[string]bool{
	"::": true,
	"|":  true,
	"|>": true,
	",":  true,
	"=":  true,
	"<>": true,
	"++": true,
	"--": true,
	"+":  true,
	"-":  true,
	"*":  true,
	"/":  true,
	"&&": true,
	"||": true,
	"->": true,
	"<-": true,
	`\\`: true,
	"\\": true,
	"=>": true,
}

var trailingContinuationWords = map[string]bool{
	"and":  true,
	"or":   true,
	"when": true,
	"in":   true,
}

var leadingContinuationOps = map[string]bool{
	"|":  true,
	"::": true,
	"|>": true,
	"<>": true,
	"++": true,
	"--": true,
	"&&": true,
	"||": true,
	"->": true,
}

// Parse tokenizes src and parses it into an *AST. It never panics, always
// terminates, and records explicit ParseError entries for unclosed or
// unexpected delimiters and blocks.
func Parse(filePath, src string) *AST {
	tokens, lexErrs := Tokenize(src)
	ast := &AST{
		FilePath: filePath,
		Errors:   append([]ParseError(nil), lexErrs...),
	}
	if len(tokens) == 0 {
		return ast
	}

	p := &parser{
		src:    src,
		tokens: tokens,
		ast:    ast,
	}
	p.parseTopLevel()
	return ast
}

type parser struct {
	src       string
	tokens    []Token
	pos       int
	depth     int
	ast       *AST
	modStack  []*ModuleDef
	funcStack []*FuncDef
}

func (p *parser) cur() Token {
	if p.pos >= len(p.tokens) {
		if len(p.tokens) > 0 {
			last := p.tokens[len(p.tokens)-1]
			return Token{Kind: TokEOF, Span: last.Span}
		}
		return Token{Kind: TokEOF}
	}
	return p.tokens[p.pos]
}

func (p *parser) peek(offset int) Token {
	idx := p.pos + offset
	if idx < 0 || idx >= len(p.tokens) {
		return Token{Kind: TokEOF}
	}
	return p.tokens[idx]
}

func (p *parser) atEOF() bool {
	return p.pos >= len(p.tokens) || p.tokens[p.pos].Kind == TokEOF
}

func (p *parser) advance() Token {
	tok := p.cur()
	if p.pos < len(p.tokens) && p.tokens[p.pos].Kind != TokEOF {
		p.pos++
	}
	return tok
}

func (p *parser) addError(msg string, sp Span) {
	p.ast.Errors = append(p.ast.Errors, ParseError{
		Message: msg,
		Span:    sp,
	})
}

func (p *parser) currentMod() *ModuleDef {
	if len(p.modStack) == 0 {
		return nil
	}
	return p.modStack[len(p.modStack)-1]
}

func (p *parser) currentFunc() *FuncDef {
	if len(p.funcStack) == 0 {
		return nil
	}
	return p.funcStack[len(p.funcStack)-1]
}

func (p *parser) addAttr(a Attr) {
	if mod := p.currentMod(); mod != nil {
		mod.Attrs = append(mod.Attrs, a)
		return
	}
	p.ast.Attrs = append(p.ast.Attrs, a)
}

func (p *parser) addCall(c Call) {
	if fn := p.currentFunc(); fn != nil {
		fn.Calls = append(fn.Calls, c)
		return
	}
	if mod := p.currentMod(); mod != nil {
		mod.Calls = append(mod.Calls, c)
		return
	}
	p.ast.TopLevelCalls = append(p.ast.TopLevelCalls, c)
}

// addClause attaches a clause to BOTH the enclosing FuncDef (for rescue,
// catch, and else kinds) AND the enclosing ModuleDef (or top-level AST).
func (p *parser) addClause(cl Clause) {
	if fn := p.currentFunc(); fn != nil {
		switch cl.Kind {
		case "rescue":
			fn.Rescues = append(fn.Rescues, cl)
		case "catch":
			fn.Catches = append(fn.Catches, cl)
		case "else":
			fn.ElseClauses = append(fn.ElseClauses, cl)
		}
	}
	if mod := p.currentMod(); mod != nil {
		mod.Clauses = append(mod.Clauses, cl)
		return
	}
	p.ast.TopLevelClauses = append(p.ast.TopLevelClauses, cl)
}

func (p *parser) skipNewlines() {
	for !p.atEOF() && p.cur().Kind == TokNewline {
		p.pos++
	}
}

func (p *parser) skipSeparators() {
	for !p.atEOF() && (p.cur().Kind == TokNewline || p.cur().Kind == TokSemi) {
		p.pos++
	}
}

func (p *parser) isWord(tok Token) bool {
	return tok.Kind == TokKeyword || tok.Kind == TokIdent
}

func (p *parser) isWordVal(tok Token, val string) bool {
	return p.isWord(tok) && tok.Value == val
}

func (p *parser) isOpVal(tok Token, val string) bool {
	return tok.Kind == TokOp && tok.Value == val
}

func (p *parser) isKwKeyVal(tok Token, val string) bool {
	return tok.Kind == TokKwKey && strings.TrimSuffix(tok.Value, ":") == val
}

func (p *parser) isSectionKeyword(tok Token) bool {
	return p.isWord(tok) && sectionKeywords[tok.Value]
}

func (p *parser) isCloser(tok Token) bool {
	switch tok.Kind {
	case TokRParen, TokRBracket, TokRBrace:
		return true
	}
	return false
}

func (p *parser) isBlockTerminator(tok Token) bool {
	return tok.Kind == TokEOF || p.isWordVal(tok, "end") || p.isSectionKeyword(tok)
}

func (p *parser) sliceRange(startIdx, endIdx int) string {
	if startIdx < 0 {
		startIdx = 0
	}
	if endIdx > len(p.tokens) {
		endIdx = len(p.tokens)
	}
	if startIdx >= endIdx {
		return ""
	}
	first := p.tokens[startIdx]
	last := p.tokens[endIdx-1]
	if first.Span.EndByte >= first.Span.StartByte &&
		last.Span.EndByte >= first.Span.StartByte &&
		first.Span.StartByte >= 0 &&
		last.Span.EndByte <= len(p.src) &&
		last.Span.EndByte > first.Span.StartByte {
		return strings.TrimSpace(p.src[first.Span.StartByte:last.Span.EndByte])
	}
	var b strings.Builder
	for i := startIdx; i < endIdx; i++ {
		if i > startIdx {
			b.WriteByte(' ')
		}
		b.WriteString(TokenDisplay(p.tokens[i]))
	}
	return strings.TrimSpace(b.String())
}

func mergeSpan(a, b Span) Span {
	if a.Line == 0 && a.EndByte == 0 {
		return b
	}
	if b.Line == 0 && b.EndByte == 0 {
		return a
	}
	out := a
	if b.EndByte > out.EndByte {
		out.EndByte = b.EndByte
	}
	return out
}

func (p *parser) enterDepth(sp Span) bool {
	if p.depth >= maxParseDepth {
		p.addError("maximum parse nesting depth exceeded", sp)
		return false
	}
	p.depth++
	return true
}

func (p *parser) leaveDepth() {
	if p.depth > 0 {
		p.depth--
	}
}

func (p *parser) parseTopLevel() {
	for !p.atEOF() {
		p.skipSeparators()
		if p.atEOF() {
			break
		}
		tok := p.cur()
		if p.isWordVal(tok, "end") {
			p.addError("unexpected 'end'", tok.Span)
			p.advance()
			continue
		}
		if p.isCloser(tok) {
			p.addError(fmt.Sprintf("unexpected '%s'", closerText(tok.Kind)), tok.Span)
			p.advance()
			continue
		}
		before := p.pos
		p.parseStatement(true, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
	}
}

func closerText(k TokenKind) string {
	switch k {
	case TokRParen:
		return ")"
	case TokRBracket:
		return "]"
	case TokRBrace:
		return "}"
	default:
		return ""
	}
}

func openerText(k TokenKind) string {
	switch k {
	case TokLParen:
		return "("
	case TokLBracket:
		return "["
	case TokLBrace:
		return "{"
	default:
		return ""
	}
}

func matchingCloser(k TokenKind) TokenKind {
	switch k {
	case TokLParen:
		return TokRParen
	case TokLBracket:
		return TokRBracket
	case TokLBrace:
		return TokRBrace
	default:
		return TokEOF
	}
}

func (p *parser) parseStatement(allowDecl, allowDoBlock bool) {
	if p.atEOF() {
		return
	}
	if !p.enterDepth(p.cur().Span) {
		p.advance()
		return
	}
	defer p.leaveDepth()

	tok := p.cur()

	if allowDecl {
		if p.isAttrStart() {
			p.parseAttr()
			return
		}
		if p.isWordVal(tok, "defmodule") || p.isWordVal(tok, "defprotocol") || p.isWordVal(tok, "defimpl") {
			p.parseDefmodule()
			return
		}
		if p.isWord(tok) && defKeywords[tok.Value] {
			p.parseDef()
			return
		}
	}

	p.parseExpr(allowDoBlock, false)
}

func (p *parser) isAttrStart() bool {
	tok := p.cur()
	if p.isOpVal(tok, "@") {
		next := p.peek(1)
		return p.isWord(next)
	}
	if (tok.Kind == TokIdent || tok.Kind == TokOp) && strings.HasPrefix(tok.Value, "@") && len(tok.Value) > 1 {
		return true
	}
	return false
}

func (p *parser) parseAttr() {
	startTok := p.advance()
	var name string
	if startTok.Value == "@" {
		nameTok := p.advance()
		name = nameTok.Value
	} else {
		name = strings.TrimPrefix(startTok.Value, "@")
	}

	valStart := p.pos
	endSpan := startTok.Span
	isDoc := docAttrs[name]

	if isDoc {
		endSpan = p.consumeDocAttrValue(endSpan)
	} else {
		endSpan = p.consumeGeneralAttrValue(endSpan)
	}

	raw := p.sliceRange(valStart, p.pos)
	p.addAttr(Attr{
		Name:     name,
		RawValue: raw,
		Span:     mergeSpan(startTok.Span, endSpan),
	})
}

// consumeDocAttrValue consumes the literal/string/heredoc/sigil/boolean value
// of @doc/@moduledoc/@typedoc/@shortdoc without parsing its contents as code.
func (p *parser) consumeDocAttrValue(endSpan Span) Span {
	if p.atEOF() || p.cur().Kind == TokNewline || p.cur().Kind == TokSemi {
		return endSpan
	}
	var delimStack []TokenKind
	for !p.atEOF() {
		tok := p.cur()
		if len(delimStack) == 0 {
			if tok.Kind == TokNewline {
				if p.shouldContinueAttrLine() {
					p.pos++
					continue
				}
				break
			}
			if tok.Kind == TokSemi || p.isWordVal(tok, "end") {
				break
			}
		}
		if tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace {
			delimStack = append(delimStack, tok.Kind)
		} else if p.isCloser(tok) {
			if len(delimStack) == 0 {
				break
			}
			delimStack = delimStack[:len(delimStack)-1]
		}
		endSpan = tok.Span
		p.pos++
	}
	return endSpan
}

func (p *parser) consumeGeneralAttrValue(endSpan Span) Span {
	if p.atEOF() || p.cur().Kind == TokNewline || p.cur().Kind == TokSemi {
		return endSpan
	}
	var delimStack []TokenKind
	doDepth := 0
	for !p.atEOF() {
		tok := p.cur()
		if len(delimStack) == 0 && doDepth == 0 {
			if tok.Kind == TokNewline {
				if p.shouldContinueAttrLine() {
					p.pos++
					continue
				}
				break
			}
			if tok.Kind == TokSemi {
				break
			}
			if p.isWordVal(tok, "end") {
				break
			}
		}
		switch {
		case tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace:
			delimStack = append(delimStack, tok.Kind)
		case p.isCloser(tok):
			if len(delimStack) == 0 {
				return endSpan
			}
			delimStack = delimStack[:len(delimStack)-1]
		case p.isWordVal(tok, "do") || p.isWordVal(tok, "fn"):
			doDepth++
		case p.isWordVal(tok, "end"):
			if doDepth > 0 {
				doDepth--
			}
		}
		endSpan = tok.Span
		p.pos++
	}
	return endSpan
}

func (p *parser) shouldContinueAttrLine() bool {
	if p.pos > 0 {
		prev := p.tokens[p.pos-1]
		if prev.Kind == TokOp && continuationOps[prev.Value] {
			return true
		}
		if prev.Kind == TokComma {
			return true
		}
		if p.isWord(prev) && trailingContinuationWords[prev.Value] {
			return true
		}
	}
	nextIdx := p.pos + 1
	for nextIdx < len(p.tokens) && p.tokens[nextIdx].Kind == TokNewline {
		nextIdx++
	}
	if nextIdx < len(p.tokens) {
		next := p.tokens[nextIdx]
		if next.Kind == TokOp && leadingContinuationOps[next.Value] {
			return true
		}
		if p.isWordVal(next, "when") {
			return true
		}
	}
	return false
}

func (p *parser) parseDefmodule() {
	startTok := p.advance() // defmodule / defprotocol / defimpl
	name := p.parseModuleName()

	// defimpl Protocol, for: Target do ... end
	if startTok.Value == "defimpl" && p.cur().Kind == TokComma {
		saved := p.pos
		p.pos++
		p.skipNewlines()
		if p.isKwKeyVal(p.cur(), "for") {
			p.pos++
			p.skipNewlines()
			bracketDepth := 0
			for !p.atEOF() {
				t := p.cur()
				if t.Kind == TokLBracket || t.Kind == TokLParen || t.Kind == TokLBrace {
					bracketDepth++
				} else if t.Kind == TokRBracket || t.Kind == TokRParen || t.Kind == TokRBrace {
					if bracketDepth > 0 {
						bracketDepth--
					}
				} else if bracketDepth == 0 && (t.Kind == TokComma || p.isWordVal(t, "do") || t.Kind == TokNewline) {
					break
				}
				p.pos++
			}
		} else {
			p.pos = saved
		}
	}

	mod := &ModuleDef{
		Name: name,
		Span: startTok.Span,
	}

	p.skipNewlines()

	// Inline defmodule Foo, do: ...
	if p.cur().Kind == TokComma {
		saved := p.pos
		p.pos++
		p.skipNewlines()
		if p.isKwKeyVal(p.cur(), "do") {
			p.pos++
			p.modStack = append(p.modStack, mod)
			endSpan := p.parseInlineBlockBody(true)
			p.modStack = p.modStack[:len(p.modStack)-1]
			mod.Span = mergeSpan(startTok.Span, endSpan)
			p.attachModule(mod)
			return
		}
		p.pos = saved
	}

	if !p.isWordVal(p.cur(), "do") {
		p.addError("expected 'do' after defmodule name", p.cur().Span)
		p.attachModule(mod)
		return
	}

	doTok := p.advance() // do
	p.modStack = append(p.modStack, mod)
	endSpan, ok := p.parseModuleBody()
	p.modStack = p.modStack[:len(p.modStack)-1]
	if !ok {
		p.addError("unclosed 'do' block for defmodule "+name, doTok.Span)
	}
	mod.Span = mergeSpan(startTok.Span, endSpan)
	p.attachModule(mod)
}

func (p *parser) attachModule(mod *ModuleDef) {
	if parent := p.currentMod(); parent != nil {
		parent.NestedModules = append(parent.NestedModules, *mod)
		return
	}
	p.ast.Modules = append(p.ast.Modules, *mod)
}

func (p *parser) parseModuleName() string {
	start := p.pos
	if p.atEOF() {
		return ""
	}
	if p.cur().Kind == TokAlias || p.isWord(p.cur()) || p.cur().Kind == TokAtom {
		p.pos++
		for !p.atEOF() {
			if p.isOpVal(p.cur(), ".") && (p.peek(1).Kind == TokAlias || p.isWord(p.peek(1))) {
				p.pos += 2
				continue
			}
			break
		}
		return p.sliceRange(start, p.pos)
	}
	// Dynamic module name, e.g. unquote(mod)
	tok := p.cur()
	if tok.Kind == TokLParen {
		p.consumeBalanced(TokLParen)
	} else {
		p.pos++
		if p.cur().Kind == TokLParen {
			p.consumeBalanced(TokLParen)
		}
	}
	return p.sliceRange(start, p.pos)
}

func (p *parser) parseModuleBody() (Span, bool) {
	lastSpan := p.cur().Span
	for !p.atEOF() {
		p.skipSeparators()
		if p.atEOF() {
			return lastSpan, false
		}
		tok := p.cur()
		if p.isWordVal(tok, "end") {
			p.advance()
			return tok.Span, true
		}
		if p.isCloser(tok) {
			p.addError(fmt.Sprintf("unexpected '%s'", closerText(tok.Kind)), tok.Span)
			lastSpan = tok.Span
			p.advance()
			continue
		}
		before := p.pos
		p.parseStatement(true, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
		if p.pos > 0 {
			lastSpan = p.tokens[p.pos-1].Span
		}
	}
	return lastSpan, false
}

func (p *parser) parseDef() {
	startTok := p.advance()
	kind := startTok.Value
	fn := &FuncDef{
		Kind: kind,
		Span: startTok.Span,
	}

	// Parse parenthesized def header wrapper: def(ping(x), do: ...)
	wrappedDef := false
	if p.cur().Kind == TokLParen {
		wrappedDef = true
		p.advance() // '('
		p.skipNewlines()
	}

	// Parse function name (including unquote(...) or operator def).
	if p.isWord(p.cur()) {
		nameStart := p.pos
		nameTok := p.advance()
		// Detect infix operator definition: def a <~> b, do: ...
		if p.cur().Kind == TokOp && p.cur().Value != "=" && p.cur().Value != "\\\\" && p.cur().Value != "->" && p.isWord(p.peek(1)) {
			opTok := p.advance()
			rhsTok := p.advance()
			fn.Name = opTok.Value
			fn.ArgsRaw = []string{nameTok.Value, rhsTok.Value}
			fn.Arity = 2
		} else {
			fn.Name = nameTok.Value
			if nameTok.Value == "unquote" && p.cur().Kind == TokLParen {
				p.skipBalancedRaw(TokLParen)
				fn.Name = p.sliceRange(nameStart, p.pos)
			}
		}
	} else if p.cur().Kind == TokOp {
		fn.Name = p.advance().Value
	}

	// Parse arguments: parenthesized or parenless (skip if infix op already parsed args).
	if fn.Arity == 0 && p.cur().Kind == TokLParen {
		args, ok := p.parseRawArgsParen()
		if ok {
			fn.ArgsRaw = args
			fn.Arity = len(args)
		}
	} else if fn.Arity == 0 && !p.isDefHeaderStop(p.cur()) {
		// Check for inline ", do:" (zero-arg) vs parenless arguments.
		if p.cur().Kind == TokComma {
			// zero-arg header followed by keyword options (e.g. ", do:" or ", to:")
		} else {
			args := p.parseDefParenlessArgs()
			fn.ArgsRaw = args
			fn.Arity = len(args)
		}
	}

	if wrappedDef && p.cur().Kind == TokComma {
		p.advance()
		p.skipNewlines()
		bodyStart, bodyEnd, foundDo, endSpan := p.parseDefInlineKwOptions(fn)
		if foundDo {
			fn.BodyText = p.sliceRange(bodyStart, bodyEnd)
		}
		if p.cur().Kind == TokRParen {
			endSpan = p.advance().Span
		}
		fn.Span = mergeSpan(startTok.Span, endSpan)
		p.attachFunc(fn)
		return
	}

	p.skipNewlines()

	// Optional guard: when ...
	if p.isWordVal(p.cur(), "when") {
		p.advance()
		guardStart := p.pos
		p.consumeDefGuard()
		fn.GuardRaw = p.sliceRange(guardStart, p.pos)
	}

	p.skipNewlines()

	// Inline keyword options: ", do: ...", ", to: ...", etc.
	if p.cur().Kind == TokComma {
		p.advance()
		p.skipNewlines()
		bodyStart, bodyEnd, foundDo, endSpan := p.parseDefInlineKwOptions(fn)
		if foundDo {
			fn.BodyText = p.sliceRange(bodyStart, bodyEnd)
		}
		fn.Span = mergeSpan(startTok.Span, endSpan)
		p.attachFunc(fn)
		return
	}

	// do ... end block
	if p.isWordVal(p.cur(), "do") {
		doTok := p.advance()
		bodyStart := p.pos
		p.funcStack = append(p.funcStack, fn)
		bodyEnd, endSpan, ok := p.parseBlockWithSections("def")
		p.funcStack = p.funcStack[:len(p.funcStack)-1]
		fn.BodyText = p.sliceRange(bodyStart, bodyEnd)
		if !ok {
			p.addError(fmt.Sprintf("unclosed 'do' block for %s %s", fn.Kind, fn.Name), doTok.Span)
		}
		fn.Span = mergeSpan(startTok.Span, endSpan)
		p.attachFunc(fn)
		return
	}

	// Header-only definition (e.g. default args declaration).
	if p.pos > 0 {
		fn.Span = mergeSpan(startTok.Span, p.tokens[p.pos-1].Span)
	}
	p.attachFunc(fn)
}

func (p *parser) attachFunc(fn *FuncDef) {
	if mod := p.currentMod(); mod != nil {
		mod.Funcs = append(mod.Funcs, *fn)
		return
	}
	p.ast.TopLevelFuncs = append(p.ast.TopLevelFuncs, *fn)
}

func (p *parser) isDefHeaderStop(tok Token) bool {
	return tok.Kind == TokEOF ||
		tok.Kind == TokNewline ||
		tok.Kind == TokSemi ||
		p.isWordVal(tok, "do") ||
		p.isWordVal(tok, "when") ||
		p.isWordVal(tok, "end") ||
		p.isCloser(tok)
}

func (p *parser) parseRawArgsParen() ([]string, bool) {
	openTok := p.advance() // '('
	var args []string
	segStart := p.pos
	var delimStack []TokenKind
	doDepth := 0

	for !p.atEOF() {
		tok := p.cur()
		if len(delimStack) == 0 && doDepth == 0 {
			if tok.Kind == TokRParen {
				seg := p.sliceRange(segStart, p.pos)
				if seg != "" {
					args = append(args, seg)
				}
				p.advance()
				return args, true
			}
			if tok.Kind == TokComma {
				seg := p.sliceRange(segStart, p.pos)
				if seg != "" {
					args = append(args, seg)
				}
				p.advance()
				segStart = p.pos
				continue
			}
		}
		switch {
		case tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace:
			delimStack = append(delimStack, tok.Kind)
		case p.isCloser(tok):
			if len(delimStack) > 0 {
				top := delimStack[len(delimStack)-1]
				if matchingCloser(top) != tok.Kind {
					p.addError(fmt.Sprintf("mismatched delimiter '%s' for '%s'", closerText(tok.Kind), openerText(top)), tok.Span)
				}
				delimStack = delimStack[:len(delimStack)-1]
			} else {
				p.addError(fmt.Sprintf("unexpected '%s'", closerText(tok.Kind)), tok.Span)
				return args, false
			}
		case p.isWordVal(tok, "do") || p.isWordVal(tok, "fn"):
			doDepth++
		case p.isWordVal(tok, "end"):
			if doDepth > 0 {
				doDepth--
			}
		}
		p.pos++
	}
	p.addError("unclosed '('", openTok.Span)
	seg := p.sliceRange(segStart, p.pos)
	if seg != "" {
		args = append(args, seg)
	}
	return args, false
}

func (p *parser) parseDefParenlessArgs() []string {
	var args []string
	segStart := p.pos
	var delimStack []TokenKind
	doDepth := 0

	for !p.atEOF() {
		tok := p.cur()
		if len(delimStack) == 0 && doDepth == 0 {
			if p.isDefHeaderStop(tok) {
				break
			}
			if tok.Kind == TokComma {
				// Stop before keyword options like ", do:" or ", to:".
				next := p.peek(1)
				if next.Kind == TokNewline {
					idx := p.pos + 2
					for idx < len(p.tokens) && p.tokens[idx].Kind == TokNewline {
						idx++
					}
					if idx < len(p.tokens) {
						next = p.tokens[idx]
					}
				}
				if next.Kind == TokKwKey {
					seg := p.sliceRange(segStart, p.pos)
					if seg != "" {
						args = append(args, seg)
					}
					break
				}
				seg := p.sliceRange(segStart, p.pos)
				if seg != "" {
					args = append(args, seg)
				}
				p.advance()
				segStart = p.pos
				continue
			}
		}
		switch {
		case tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace:
			delimStack = append(delimStack, tok.Kind)
		case p.isCloser(tok):
			if len(delimStack) > 0 {
				delimStack = delimStack[:len(delimStack)-1]
			} else {
				break
			}
		case p.isWordVal(tok, "do") || p.isWordVal(tok, "fn"):
			doDepth++
		case p.isWordVal(tok, "end"):
			if doDepth > 0 {
				doDepth--
			}
		}
		p.pos++
	}
	seg := p.sliceRange(segStart, p.pos)
	if seg != "" {
		args = append(args, seg)
	}
	return args
}

func (p *parser) consumeDefGuard() {
	var delimStack []TokenKind
	for !p.atEOF() {
		tok := p.cur()
		if len(delimStack) == 0 {
			if tok.Kind == TokNewline {
				if p.shouldContinueGuard() {
					p.pos++
					continue
				}
				break
			}
			if tok.Kind == TokSemi || p.isWordVal(tok, "do") || tok.Kind == TokComma || p.isWordVal(tok, "end") {
				break
			}
		}
		if tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace {
			delimStack = append(delimStack, tok.Kind)
		} else if p.isCloser(tok) {
			if len(delimStack) == 0 {
				break
			}
			delimStack = delimStack[:len(delimStack)-1]
		}
		p.pos++
	}
}

func (p *parser) shouldContinueGuard() bool {
	if p.pos > 0 {
		prev := p.tokens[p.pos-1]
		if prev.Kind == TokOp && continuationOps[prev.Value] {
			return true
		}
		if p.isWord(prev) && trailingContinuationWords[prev.Value] {
			return true
		}
	}
	return false
}

func (p *parser) parseDefInlineKwOptions(fn *FuncDef) (bodyStart, bodyEnd int, foundDo bool, endSpan Span) {
	if p.pos > 0 {
		endSpan = p.tokens[p.pos-1].Span
	}
	p.funcStack = append(p.funcStack, fn)
	defer func() {
		p.funcStack = p.funcStack[:len(p.funcStack)-1]
	}()

	for !p.atEOF() {
		p.skipNewlines()
		tok := p.cur()
		if tok.Kind != TokKwKey {
			break
		}
		key := strings.TrimSuffix(tok.Value, ":")
		p.advance() // key:
		p.skipNewlines()

		valStart := p.pos
		if key == "do" {
			foundDo = true
			bodyStart = valStart
		}
		lastSpan := p.parseInlineOptionExpr(key)
		if key == "do" {
			bodyEnd = p.pos
		}
		endSpan = lastSpan

		p.skipNewlines()
		if p.cur().Kind == TokComma {
			next := p.peek(1)
			if next.Kind == TokNewline {
				idx := p.pos + 2
				for idx < len(p.tokens) && p.tokens[idx].Kind == TokNewline {
					idx++
				}
				if idx < len(p.tokens) {
					next = p.tokens[idx]
				}
			}
			if next.Kind == TokKwKey {
				p.advance()
				continue
			}
		}
		break
	}
	return bodyStart, bodyEnd, foundDo, endSpan
}

func (p *parser) parseInlineOptionExpr(sectionKind string) Span {
	lastSpan := p.cur().Span
	for !p.atEOF() {
		tok := p.cur()
		if tok.Kind == TokNewline || tok.Kind == TokSemi || tok.Kind == TokComma ||
			p.isWordVal(tok, "end") || p.isCloser(tok) {
			break
		}
		if sectionKeywords[sectionKind] && tok.Kind == TokLParen {
			p.advance() // '('
			p.skipNewlines()
			for !p.atEOF() && p.cur().Kind != TokRParen {
				p.skipSeparators()
				if p.cur().Kind == TokRParen {
					break
				}
				if p.hasArrowAhead() {
					p.parseClause(sectionKind)
					continue
				}
				before := p.pos
				p.parseExpr(true, true)
				if p.pos == before && !p.atEOF() {
					p.pos++
				}
			}
			if p.cur().Kind == TokRParen {
				lastSpan = p.advance().Span
			}
			continue
		}
		if sectionKeywords[sectionKind] && p.hasArrowAhead() {
			p.parseClause(sectionKind)
			if p.pos > 0 {
				lastSpan = p.tokens[p.pos-1].Span
			}
			continue
		}
		before := p.pos
		p.parseExpr(true, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
		if p.pos > 0 {
			lastSpan = p.tokens[p.pos-1].Span
		}
	}
	return lastSpan
}

func (p *parser) parseInlineBlockBody(allowDecl bool) Span {
	lastSpan := p.cur().Span
	p.skipNewlines()
	for !p.atEOF() {
		tok := p.cur()
		if tok.Kind == TokNewline || tok.Kind == TokSemi || p.isWordVal(tok, "end") || p.isCloser(tok) {
			break
		}
		if tok.Kind == TokComma {
			next := p.peek(1)
			if next.Kind == TokKwKey {
				p.advance() // ','
				key := strings.TrimSuffix(p.advance().Value, ":")
				lastSpan = p.parseInlineOptionExpr(key)
				continue
			}
			break
		}
		before := p.pos
		p.parseStatement(allowDecl, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
		if p.pos > 0 {
			lastSpan = p.tokens[p.pos-1].Span
		}
	}
	return lastSpan
}

// parseBlockWithSections parses statements and clauses inside a do...end
// block, handling rescue/catch/after/else section switches.
// It returns (bodyEndIdx, endSpan, closedOK). bodyEndIdx points right after the
// matching 'end' token's predecessor (so excluding 'end').
func (p *parser) parseBlockWithSections(initialKind string) (int, Span, bool) {
	section := initialKind
	lastSpan := p.cur().Span

	for !p.atEOF() {
		p.skipSeparators()
		if p.atEOF() {
			return p.pos, lastSpan, false
		}
		tok := p.cur()
		if p.isWordVal(tok, "end") {
			endIdx := p.pos
			p.advance()
			return endIdx, tok.Span, true
		}
		if p.isCloser(tok) {
			p.addError(fmt.Sprintf("unexpected '%s'", closerText(tok.Kind)), tok.Span)
			lastSpan = tok.Span
			p.advance()
			continue
		}
		if p.isSectionKeyword(tok) {
			section = tok.Value
			lastSpan = tok.Span
			p.advance()
			continue
		}
		if p.hasArrowAhead() {
			p.parseClause(section)
			if p.pos > 0 {
				lastSpan = p.tokens[p.pos-1].Span
			}
			continue
		}
		before := p.pos
		p.parseStatement(false, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
		if p.pos > 0 {
			lastSpan = p.tokens[p.pos-1].Span
		}
	}
	return p.pos, lastSpan, false
}

// hasArrowAhead reports whether the current statement contains a top-level '->'
// before the next newline/semicolon/end/section keyword/closer.
func (p *parser) hasArrowAhead() bool {
	var delimStack []TokenKind
	doDepth := 0
	for i := p.pos; i < len(p.tokens); i++ {
		tok := p.tokens[i]
		if tok.Kind == TokEOF {
			return false
		}
		if len(delimStack) == 0 && doDepth == 0 {
			if p.isOpVal(tok, "->") {
				return true
			}
			if tok.Kind == TokNewline || tok.Kind == TokSemi {
				return false
			}
			if p.isWordVal(tok, "end") || p.isSectionKeyword(tok) || p.isCloser(tok) {
				return false
			}
		}
		switch {
		case tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace:
			delimStack = append(delimStack, tok.Kind)
		case p.isCloser(tok):
			if len(delimStack) == 0 {
				return false
			}
			delimStack = delimStack[:len(delimStack)-1]
		case p.isWordVal(tok, "do") || p.isWordVal(tok, "fn"):
			doDepth++
		case p.isWordVal(tok, "end"):
			if doDepth > 0 {
				doDepth--
			}
		}
	}
	return false
}

func (p *parser) parseClause(kind string) {
	patStart := p.pos
	startSpan := p.cur().Span
	var delimStack []TokenKind
	doDepth := 0
	foundArrow := false

	// Consume pattern tokens up to '->'.
	for !p.atEOF() {
		tok := p.cur()
		if len(delimStack) == 0 && doDepth == 0 && p.isOpVal(tok, "->") {
			foundArrow = true
			break
		}
		switch {
		case tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace:
			delimStack = append(delimStack, tok.Kind)
		case p.isCloser(tok):
			if len(delimStack) > 0 {
				delimStack = delimStack[:len(delimStack)-1]
			} else {
				return
			}
		case p.isWordVal(tok, "do") || p.isWordVal(tok, "fn"):
			doDepth++
		case p.isWordVal(tok, "end"):
			if doDepth > 0 {
				doDepth--
			}
		}
		p.pos++
	}
	patEnd := p.pos
	pattern := p.sliceRange(patStart, patEnd)

	// Extract calls from cond clause tests and from `when` guards in patterns.
	p.scanPatternForCalls(kind, patStart, patEnd)

	if !foundArrow {
		return
	}
	p.advance() // '->'

	// Parse clause body until next clause, section switch, or 'end'.
	bodyStart := p.pos
	p.skipSeparators()
	if !p.isBlockTerminator(p.cur()) && !p.isCloser(p.cur()) && !p.hasArrowAhead() {
		bodyStart = p.pos
	}
	for !p.atEOF() {
		p.skipSeparators()
		if p.atEOF() || p.isBlockTerminator(p.cur()) || p.isCloser(p.cur()) || p.hasArrowAhead() {
			break
		}
		before := p.pos
		p.parseStatement(false, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
	}
	bodyEnd := p.pos
	// Trim trailing newlines/semis from bodyEnd index.
	for bodyEnd > bodyStart && (p.tokens[bodyEnd-1].Kind == TokNewline || p.tokens[bodyEnd-1].Kind == TokSemi) {
		bodyEnd--
	}
	bodyText := p.sliceRange(bodyStart, bodyEnd)
	endSpan := startSpan
	if bodyEnd > 0 && bodyEnd-1 < len(p.tokens) {
		endSpan = p.tokens[bodyEnd-1].Span
	} else if patEnd > 0 && patEnd-1 < len(p.tokens) {
		endSpan = p.tokens[patEnd-1].Span
	}

	p.addClause(Clause{
		Kind:     kind,
		Pattern:  pattern,
		BodyText: bodyText,
		Span:     mergeSpan(startSpan, endSpan),
	})
}

func (p *parser) scanPatternForCalls(kind string, startIdx, endIdx int) {
	if startIdx >= endIdx {
		return
	}
	scanStart := startIdx
	if kind != "cond" {
		// Only scan guard expressions after top-level `when`.
		depth := 0
		foundWhen := false
		for i := startIdx; i < endIdx; i++ {
			tok := p.tokens[i]
			if tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace {
				depth++
			} else if p.isCloser(tok) && depth > 0 {
				depth--
			} else if depth == 0 && p.isWordVal(tok, "when") {
				scanStart = i + 1
				foundWhen = true
				break
			}
		}
		if !foundWhen {
			return
		}
	}
	savedPos := p.pos
	savedTokens := p.tokens
	// Temporarily limit parser slice to [scanStart, endIdx) with an EOF cap.
	sub := make([]Token, (endIdx-scanStart)+1)
	copy(sub, savedTokens[scanStart:endIdx])
	sub[len(sub)-1] = Token{Kind: TokEOF, Span: savedTokens[endIdx-1].Span}
	p.tokens = sub
	p.pos = 0
	for !p.atEOF() {
		before := p.pos
		p.parseExpr(false, false)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
	}
	p.tokens = savedTokens
	p.pos = savedPos
}

// parseExpr parses an expression (including pipelines and optional do blocks).
// If stopAtComma is true, stops before a top-level comma.
func (p *parser) parseExpr(allowDoBlock, stopAtComma bool) {
	afterPipe := false
	for !p.atEOF() {
		tok := p.cur()
		if tok.Kind == TokNewline || tok.Kind == TokSemi || p.isCloser(tok) || p.isBlockTerminator(tok) {
			break
		}
		if stopAtComma && tok.Kind == TokComma {
			break
		}
		if p.isOpVal(tok, "->") {
			break
		}
		if !allowDoBlock && (p.isWordVal(tok, "do") || p.isKwKeyVal(tok, "do")) {
			break
		}
		if p.isOpVal(tok, "|>") {
			p.advance()
			p.skipNewlines()
			afterPipe = true
			continue
		}
		before := p.pos
		p.parsePrimary(allowDoBlock, afterPipe)
		afterPipe = false
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
	}
}

func (p *parser) parsePrimary(allowDoBlock, afterPipe bool) {
	if p.atEOF() {
		return
	}
	tok := p.cur()

	// Control-flow blocks: try, case, cond, with, if, unless, receive, for
	// Parenthesized calls like if(cond, do: a, else: b) must parse as calls so
	// they do not swallow sibling case clauses waiting for `do ... end`.
	if p.isWord(tok) && controlBlockKeywords[tok.Value] &&
		!((tok.Value == "if" || tok.Value == "unless") && p.peek(1).Kind == TokLParen) {
		p.parseControlBlock()
		return
	}

	// Anonymous function: fn ... end
	if p.isWordVal(tok, "fn") {
		p.parseFnBlock()
		return
	}

	// Grouped/delimited expressions: (...), [...], {...}
	if tok.Kind == TokLParen || tok.Kind == TokLBracket || tok.Kind == TokLBrace {
		p.parseDelimited(tok.Kind)
		// Support chained call like expr.fun(...) or fun.(...)
		p.parseTrailingChain(allowDoBlock)
		return
	}

	// Struct literal: %Foo{...} or map literal %{...}
	if tok.Kind == TokPercent {
		p.advance()
		if p.cur().Kind == TokAlias || p.isWord(p.cur()) {
			p.parseModuleName()
		}
		if p.cur().Kind == TokLBrace {
			p.parseDelimited(TokLBrace)
		}
		p.parseTrailingChain(allowDoBlock)
		return
	}

	// Remote call starting with Alias (Mod.Sub.fun) or Atom (:ets.new)
	if tok.Kind == TokAlias || tok.Kind == TokAtom {
		if p.isRemoteCallAhead() {
			p.parseRemoteCall(allowDoBlock, afterPipe)
			return
		}
		p.advance()
		p.parseTrailingChain(allowDoBlock)
		return
	}

	// Identifier or keyword call (local, remote var.fun, or parenless keyword call)
	if p.isWord(tok) {
		// Remote call on lowercase receiver: mod.fun(...) or mod.fun after |>
		if p.isOpVal(p.peek(1), ".") && p.isWord(p.peek(2)) {
			p.parseRemoteCall(allowDoBlock, afterPipe)
			return
		}
		// Anonymous function invocation: fun.(args)
		if p.isOpVal(p.peek(1), ".") && p.peek(2).Kind == TokLParen {
			p.advance() // name
			p.advance() // '.'
			p.parseDelimited(TokLParen)
			p.parseTrailingChain(allowDoBlock)
			return
		}
		// Local call with parentheses: foo(args)
		if p.peek(1).Kind == TokLParen {
			p.parseLocalCall(allowDoBlock)
			return
		}
		// Parenless keyword call: use, import, alias, require, raise, throw,
		// assert, refute, apply, test, setup, on_exit, describe, etc.
		if parenlessCallKeywords[tok.Value] && p.isParenlessCallPosition(allowDoBlock) {
			p.parseParenlessCall(allowDoBlock)
			return
		}
		// Bare call after pipeline operator: x |> inspect
		if afterPipe && !isLiteralWord(tok.Value) {
			nameTok := p.advance()
			p.addCall(Call{
				Name: nameTok.Value,
				Span: nameTok.Span,
			})
			return
		}
		// Arbitrary local call with direct do block: my_macro do ... end
		if allowDoBlock && p.isWordVal(p.peek(1), "do") && !isLiteralWord(tok.Value) && !isOperatorWord(tok.Value) {
			nameTok := p.advance()
			doTok := p.advance()
			_, endSpan, ok := p.parseBlockWithSections("block")
			if !ok {
				p.addError(fmt.Sprintf("unclosed 'do' block for %s", nameTok.Value), doTok.Span)
			}
			p.addCall(Call{
				Name:       nameTok.Value,
				HasDoBlock: true,
				Span:       mergeSpan(nameTok.Span, endSpan),
			})
			return
		}
		p.advance()
		return
	}

	// Extract calls from #{...} interpolation inside double-quoted strings,
	// heredocs, and interpolating (lowercase) sigils.
	if tok.Kind == TokString || (tok.Kind == TokSigil && tok.SigilName >= 'a' && tok.SigilName <= 'z') {
		p.parseInterpolatedCalls(tok.Value)
		p.advance()
		return
	}

	// Skip literal, operator, comma, kwkey, etc.
	p.advance()
}

func (p *parser) parseInterpolatedCalls(val string) {
	if !strings.Contains(val, "#{") {
		return
	}
	for i := 0; i < len(val)-1; i++ {
		if val[i] == '\\' {
			i++
			continue
		}
		if val[i] == '#' && val[i+1] == '{' {
			start := i + 2
			depth := 1
			j := start
			for j < len(val) && depth > 0 {
				ch := val[j]
				if ch == '\\' {
					j += 2
					continue
				}
				if ch == '"' {
					j++
					for j < len(val) {
						if val[j] == '\\' {
							j += 2
							continue
						}
						if val[j] == '"' {
							j++
							break
						}
						j++
					}
					continue
				}
				if ch == '{' {
					depth++
				} else if ch == '}' {
					depth--
					if depth == 0 {
						break
					}
				}
				j++
			}
			if depth == 0 {
				inner := val[start:j]
				sub := Parse(p.ast.FilePath, inner)
				for _, c := range AllCalls(sub) {
					p.addCall(c)
				}
				i = j
			}
		}
	}
}

func isLiteralWord(w string) bool {
	return w == "true" || w == "false" || w == "nil"
}

func isOperatorWord(w string) bool {
	return w == "and" || w == "or" || w == "not" || w == "in" || w == "when"
}

func (p *parser) isRemoteCallAhead() bool {
	i := p.pos
	if i >= len(p.tokens) {
		return false
	}
	if p.tokens[i].Kind != TokAlias && p.tokens[i].Kind != TokAtom && !p.isWord(p.tokens[i]) {
		return false
	}
	// Walk dotted segments: Mod.Sub.fun or :ets.new
	hasDot := false
	for i+2 < len(p.tokens) && p.isOpVal(p.tokens[i+1], ".") {
		next := p.tokens[i+2]
		if next.Kind == TokAlias || p.isWord(next) || next.Kind == TokAtom {
			hasDot = true
			i += 2
			continue
		}
		break
	}
	if !hasDot {
		return false
	}
	// Final segment must be a function name (ident/keyword or atom), not an Alias alone.
	last := p.tokens[i]
	return p.isWord(last) || last.Kind == TokAtom
}

func (p *parser) isParenlessCallPosition(allowDoBlock bool) bool {
	next := p.peek(1)
	if next.Kind == TokEOF || next.Kind == TokNewline || next.Kind == TokSemi {
		return false
	}
	if next.Kind == TokLParen {
		return true
	}
	if allowDoBlock && p.isWordVal(next, "do") {
		return true
	}
	if next.Kind == TokOp {
		// Variable usage: test = 1, setup == x, apply + 1, assert |> foo
		switch next.Value {
		case "&", "!", "^", "~", "@", "+", "-", ":", "...":
			return true
		default:
			return false
		}
	}
	if next.Kind == TokComma || p.isCloser(next) || p.isBlockTerminator(next) {
		return false
	}
	switch next.Kind {
	case TokIdent, TokAlias, TokAtom, TokKwKey, TokString, TokCharlist, TokSigil,
		TokInt, TokFloat, TokLBracket, TokLBrace, TokPercent:
		return true
	case TokKeyword:
		if next.Value == "end" || next.Value == "else" || next.Value == "rescue" ||
			next.Value == "catch" || next.Value == "after" || next.Value == "when" ||
			next.Value == "in" || next.Value == "and" || next.Value == "or" {
			return false
		}
		if next.Value == "do" {
			return allowDoBlock
		}
		return true
	}
	return false
}

func (p *parser) parseRemoteCall(allowDoBlock, afterPipe bool) {
	startIdx := p.pos
	startTok := p.cur()

	// Collect all dotted segments.
	lastDotIdx := -1
	for !p.atEOF() {
		if p.isOpVal(p.peek(1), ".") && (p.peek(2).Kind == TokAlias || p.isWord(p.peek(2)) || p.peek(2).Kind == TokAtom) {
			lastDotIdx = p.pos + 1
			p.pos += 2
			continue
		}
		break
	}
	nameTok := p.advance()
	receiver := ""
	if lastDotIdx > startIdx {
		receiver = p.sliceRange(startIdx, lastDotIdx)
		// Normalize atom receiver to always start with ':' (e.g. ":ets").
		if startTok.Kind == TokAtom && receiver != "" && !strings.HasPrefix(receiver, ":") {
			receiver = ":" + receiver
		}
	}
	name := nameTok.Value
	if nameTok.Kind == TokAtom {
		name = strings.TrimPrefix(name, ":")
	}

	// Avoid false positives on struct/map field access like conn.assigns by
	// only treating lowercase var.fun as a call when followed by '(', 'do',
	// or directly after a pipeline operator '|>'.
	if startTok.Kind == TokIdent && !afterPipe && p.cur().Kind != TokLParen && !(allowDoBlock && p.isWordVal(p.cur(), "do")) {
		return
	}

	call := Call{
		Receiver: receiver,
		Name:     name,
		Span:     mergeSpan(startTok.Span, nameTok.Span),
	}

	if p.cur().Kind == TokLParen {
		args, endSpan := p.parseCallArgsParen()
		call.ArgsRaw = args
		call.Span = mergeSpan(startTok.Span, endSpan)
	}

	if allowDoBlock && p.isWordVal(p.cur(), "do") {
		doTok := p.advance()
		call.HasDoBlock = true
		_, endSpan, ok := p.parseBlockWithSections("block")
		if !ok {
			p.addError(fmt.Sprintf("unclosed 'do' block for %s.%s", receiver, name), doTok.Span)
		}
		call.Span = mergeSpan(startTok.Span, endSpan)
	}

	p.addCall(call)
	p.parseTrailingChain(allowDoBlock)
}

func (p *parser) parseLocalCall(allowDoBlock bool) {
	nameTok := p.advance()
	args, endSpan := p.parseCallArgsParen()
	call := Call{
		Name:    nameTok.Value,
		ArgsRaw: args,
		Span:    mergeSpan(nameTok.Span, endSpan),
	}

	if allowDoBlock && p.isWordVal(p.cur(), "do") {
		doTok := p.advance()
		call.HasDoBlock = true
		_, blockEnd, ok := p.parseBlockWithSections("block")
		if !ok {
			p.addError(fmt.Sprintf("unclosed 'do' block for %s", nameTok.Value), doTok.Span)
		}
		call.Span = mergeSpan(nameTok.Span, blockEnd)
	}

	p.addCall(call)
	p.parseTrailingChain(allowDoBlock)
}

func (p *parser) parseParenlessCall(allowDoBlock bool) {
	nameTok := p.advance()
	call := Call{
		Name: nameTok.Value,
		Span: nameTok.Span,
	}

	if p.cur().Kind == TokLParen {
		args, endSpan := p.parseCallArgsParen()
		call.ArgsRaw = args
		call.Span = mergeSpan(nameTok.Span, endSpan)
	} else {
		var args []string
		for !p.atEOF() {
			tok := p.cur()
			if tok.Kind == TokNewline || tok.Kind == TokSemi || p.isCloser(tok) || p.isBlockTerminator(tok) {
				break
			}
			if p.isOpVal(tok, "|>") || p.isOpVal(tok, "->") {
				break
			}
			if p.isWordVal(tok, "do") {
				break
			}
			if p.isKwKeyVal(tok, "do") {
				call.HasDoBlock = true
				p.advance() // do:
				endSpan := p.parseInlineOptionExpr("do")
				call.Span = mergeSpan(call.Span, endSpan)
				break
			}
			segStart := p.pos
			p.parseExpr(false, true)
			if p.pos == segStart && !p.atEOF() {
				p.pos++
			}
			seg := p.sliceRange(segStart, p.pos)
			if seg != "" {
				args = append(args, seg)
			}
			if p.pos > 0 {
				call.Span = mergeSpan(call.Span, p.tokens[p.pos-1].Span)
			}
			if p.cur().Kind == TokComma {
				next := p.peek(1)
				if next.Kind == TokNewline {
					idx := p.pos + 2
					for idx < len(p.tokens) && p.tokens[idx].Kind == TokNewline {
						idx++
					}
					if idx < len(p.tokens) {
						next = p.tokens[idx]
					}
				}
				if p.isKwKeyVal(next, "do") {
					p.advance() // ','
					p.skipNewlines()
					p.advance() // do:
					call.HasDoBlock = true
					endSpan := p.parseInlineOptionExpr("do")
					call.Span = mergeSpan(call.Span, endSpan)
					break
				}
				p.advance() // ','
				p.skipNewlines()
				continue
			}
			break
		}
		call.ArgsRaw = args
	}

	if allowDoBlock && p.isWordVal(p.cur(), "do") {
		doTok := p.advance()
		call.HasDoBlock = true
		_, endSpan, ok := p.parseBlockWithSections("block")
		if !ok {
			p.addError(fmt.Sprintf("unclosed 'do' block for %s", nameTok.Value), doTok.Span)
		}
		call.Span = mergeSpan(nameTok.Span, endSpan)
	}

	p.addCall(call)
}

func (p *parser) parseCallArgsParen() ([]string, Span) {
	openTok := p.advance() // '('
	var args []string
	lastSpan := openTok.Span

	for !p.atEOF() {
		p.skipNewlines()
		tok := p.cur()
		if tok.Kind == TokRParen {
			p.advance()
			return args, tok.Span
		}
		if p.isCloser(tok) {
			p.addError(fmt.Sprintf("mismatched delimiter '%s' for '('", closerText(tok.Kind)), tok.Span)
			p.advance()
			return args, tok.Span
		}
		if p.isWordVal(tok, "end") {
			p.addError("unclosed '(' before 'end'", openTok.Span)
			return args, lastSpan
		}
		segStart := p.pos
		p.parseExpr(true, true)
		if p.pos == segStart && !p.atEOF() {
			p.pos++
		}
		seg := p.sliceRange(segStart, p.pos)
		if seg != "" {
			args = append(args, seg)
		}
		if p.pos > 0 {
			lastSpan = p.tokens[p.pos-1].Span
		}
		p.skipNewlines()
		if p.cur().Kind == TokComma {
			p.advance()
			continue
		}
	}
	p.addError("unclosed '('", openTok.Span)
	return args, lastSpan
}

func (p *parser) parseTrailingChain(allowDoBlock bool) {
	for !p.atEOF() {
		if !p.isOpVal(p.cur(), ".") {
			return
		}
		next := p.peek(1)
		if next.Kind == TokLParen {
			p.advance() // '.'
			p.parseDelimited(TokLParen)
			continue
		}
		if p.isWord(next) || next.Kind == TokAtom {
			dotIdx := p.pos
			p.advance() // '.'
			nameTok := p.advance()
			// Only emit chained call when followed by '(' or 'do'.
			if p.cur().Kind == TokLParen || (allowDoBlock && p.isWordVal(p.cur(), "do")) {
				name := nameTok.Value
				if nameTok.Kind == TokAtom {
					name = strings.TrimPrefix(name, ":")
				}
				call := Call{
					Name: name,
					Span: mergeSpan(p.tokens[dotIdx].Span, nameTok.Span),
				}
				if p.cur().Kind == TokLParen {
					args, endSpan := p.parseCallArgsParen()
					call.ArgsRaw = args
					call.Span = mergeSpan(call.Span, endSpan)
				}
				if allowDoBlock && p.isWordVal(p.cur(), "do") {
					doTok := p.advance()
					call.HasDoBlock = true
					_, endSpan, ok := p.parseBlockWithSections("block")
					if !ok {
						p.addError(fmt.Sprintf("unclosed 'do' block for %s", name), doTok.Span)
					}
					call.Span = mergeSpan(call.Span, endSpan)
				}
				p.addCall(call)
				continue
			}
			continue
		}
		return
	}
}

func (p *parser) parseControlBlock() {
	kwTok := p.advance()
	kind := kwTok.Value

	// Parse header expressions up to 'do' (block) or ', do:' (inline).
	for !p.atEOF() {
		tok := p.cur()
		if p.isWordVal(tok, "do") {
			break
		}
		if p.isKwKeyVal(tok, "do") {
			p.advance() // do:
			p.parseInlineOptionExpr(kind)
			p.parseTrailingInlineSections()
			return
		}
		if tok.Kind == TokComma {
			next := p.peek(1)
			if next.Kind == TokNewline {
				idx := p.pos + 2
				for idx < len(p.tokens) && p.tokens[idx].Kind == TokNewline {
					idx++
				}
				if idx < len(p.tokens) {
					next = p.tokens[idx]
				}
			}
			if p.isKwKeyVal(next, "do") {
				p.advance() // ','
				p.skipNewlines()
				p.advance() // do:
				p.parseInlineOptionExpr(kind)
				p.parseTrailingInlineSections()
				return
			}
			p.advance()
			continue
		}
		if tok.Kind == TokNewline {
			p.pos++
			continue
		}
		if tok.Kind == TokSemi || p.isWordVal(tok, "end") || p.isCloser(tok) {
			break
		}
		before := p.pos
		p.parseExpr(false, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
	}

	if !p.isWordVal(p.cur(), "do") {
		p.addError(fmt.Sprintf("expected 'do' for '%s' block", kind), kwTok.Span)
		return
	}
	doTok := p.advance()
	_, _, ok := p.parseBlockWithSections(kind)
	if !ok {
		p.addError(fmt.Sprintf("unclosed 'do' block for '%s'", kind), doTok.Span)
	}
}

func (p *parser) parseTrailingInlineSections() {
	for !p.atEOF() {
		p.skipNewlines()
		if p.cur().Kind != TokComma {
			break
		}
		next := p.peek(1)
		if next.Kind == TokNewline {
			idx := p.pos + 2
			for idx < len(p.tokens) && p.tokens[idx].Kind == TokNewline {
				idx++
			}
			if idx < len(p.tokens) {
				next = p.tokens[idx]
			}
		}
		if next.Kind != TokKwKey {
			break
		}
		key := strings.TrimSuffix(next.Value, ":")
		if !sectionKeywords[key] {
			break
		}
		p.advance() // ','
		p.skipNewlines()
		p.advance() // key:
		p.parseInlineOptionExpr(key)
	}
}

func (p *parser) parseFnBlock() {
	fnTok := p.advance() // 'fn'
	lastSpan := fnTok.Span
	for !p.atEOF() {
		p.skipSeparators()
		if p.atEOF() {
			p.addError("unclosed 'fn' block", fnTok.Span)
			return
		}
		tok := p.cur()
		if p.isWordVal(tok, "end") {
			p.advance()
			return
		}
		if p.isCloser(tok) {
			p.addError(fmt.Sprintf("unclosed 'fn' block before '%s'", closerText(tok.Kind)), fnTok.Span)
			return
		}
		if p.hasArrowAhead() {
			p.parseClause("fn")
			if p.pos > 0 {
				lastSpan = p.tokens[p.pos-1].Span
			}
			continue
		}
		before := p.pos
		p.parseExpr(true, false)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
		if p.pos > 0 {
			lastSpan = p.tokens[p.pos-1].Span
		}
	}
	_ = lastSpan
	p.addError("unclosed 'fn' block", fnTok.Span)
}

func (p *parser) parseDelimited(openKind TokenKind) {
	openTok := p.advance()
	wantClose := matchingCloser(openKind)

	for !p.atEOF() {
		p.skipSeparators()
		tok := p.cur()
		if tok.Kind == wantClose {
			p.advance()
			return
		}
		if p.isCloser(tok) {
			p.addError(fmt.Sprintf("mismatched delimiter '%s' for '%s'", closerText(tok.Kind), openerText(openKind)), tok.Span)
			p.advance()
			return
		}
		if p.isWordVal(tok, "end") {
			p.addError(fmt.Sprintf("unclosed '%s' before 'end'", openerText(openKind)), openTok.Span)
			return
		}
		before := p.pos
		p.parseExpr(true, true)
		if p.pos == before && !p.atEOF() {
			p.pos++
		}
		if p.cur().Kind == TokComma {
			p.advance()
		}
	}
	p.addError(fmt.Sprintf("unclosed '%s'", openerText(openKind)), openTok.Span)
}

func (p *parser) consumeBalanced(openKind TokenKind) {
	wantClose := matchingCloser(openKind)
	openTok := p.advance()
	depth := 1
	for !p.atEOF() && depth > 0 {
		tok := p.cur()
		if tok.Kind == openKind {
			depth++
		} else if tok.Kind == wantClose {
			depth--
		}
		p.pos++
	}
	if depth > 0 {
		p.addError(fmt.Sprintf("unclosed '%s'", openerText(openKind)), openTok.Span)
	}
}

func (p *parser) skipBalancedRaw(openKind TokenKind) int {
	start := p.pos
	p.consumeBalanced(openKind)
	return p.pos - start
}

var silentSwallowBodies = map[string]struct{}{
	":ok":        {},
	"nil":        {},
	"[]":         {},
	"%{}":        {},
	"true":       {},
	"false":      {},
	"{:ok, nil}": {},
	"{:ok, []}":  {},
	"{:ok, %{}}": {},
	"{:ok, :ok}": {},
}

// AllModules returns every module in a in pre-order, including nested modules.
func AllModules(a *AST) []ModuleDef {
	if a == nil {
		return nil
	}
	var out []ModuleDef
	appendModules(&out, a.Modules)
	return out
}

func appendModules(out *[]ModuleDef, mods []ModuleDef) {
	for i := range mods {
		*out = append(*out, mods[i])
		if len(mods[i].NestedModules) > 0 {
			appendModules(out, mods[i].NestedModules)
		}
	}
}

// AllFuncs returns every function definition at top level and in all modules.
func AllFuncs(a *AST) []FuncDef {
	if a == nil {
		return nil
	}
	out := make([]FuncDef, 0, len(a.TopLevelFuncs))
	out = append(out, a.TopLevelFuncs...)
	mods := AllModules(a)
	for i := range mods {
		out = append(out, mods[i].Funcs...)
	}
	return out
}

// AllCalls returns every call at top level, in all modules, and in all funcs.
func AllCalls(a *AST) []Call {
	if a == nil {
		return nil
	}
	out := make([]Call, 0, len(a.TopLevelCalls))
	out = append(out, a.TopLevelCalls...)
	mods := AllModules(a)
	for i := range mods {
		out = append(out, mods[i].Calls...)
	}
	funcs := AllFuncs(a)
	for i := range funcs {
		out = append(out, funcs[i].Calls...)
	}
	return out
}

// AllClauses returns clauses at top level, in all modules, and in all funcs,
// deduplicated by Span (since rescue/catch/else clauses are attached to both
// their enclosing FuncDef and ModuleDef).
// If kind is empty, all clauses are returned.
func AllClauses(a *AST, kind string) []Clause {
	if a == nil {
		return nil
	}
	var out []Clause
	seen := make(map[Span]bool)
	appendDedup := func(clauses []Clause) {
		for i := range clauses {
			if kind != "" && clauses[i].Kind != kind {
				continue
			}
			if seen[clauses[i].Span] {
				continue
			}
			seen[clauses[i].Span] = true
			out = append(out, clauses[i])
		}
	}
	appendDedup(a.TopLevelClauses)
	mods := AllModules(a)
	for i := range mods {
		appendDedup(mods[i].Clauses)
	}
	funcs := AllFuncs(a)
	for i := range funcs {
		appendDedup(funcs[i].Rescues)
		appendDedup(funcs[i].Catches)
		appendDedup(funcs[i].ElseClauses)
	}
	return out
}

// AllRescues returns all rescue clauses in a, deduplicated by Span.
func AllRescues(a *AST) []Clause {
	return collectClausesByKind(a, "rescue", func(f *FuncDef) []Clause {
		return f.Rescues
	})
}

// AllCatches returns all catch clauses in a, deduplicated by Span.
func AllCatches(a *AST) []Clause {
	return collectClausesByKind(a, "catch", func(f *FuncDef) []Clause {
		return f.Catches
	})
}

func collectClausesByKind(a *AST, kind string, funcSlice func(*FuncDef) []Clause) []Clause {
	if a == nil {
		return nil
	}
	var out []Clause
	seen := make(map[Span]struct{})
	add := func(c Clause) {
		if _, dup := seen[c.Span]; dup {
			return
		}
		seen[c.Span] = struct{}{}
		out = append(out, c)
	}

	matched := AllClauses(a, kind)
	for i := range matched {
		add(matched[i])
	}
	funcs := AllFuncs(a)
	for i := range funcs {
		extra := funcSlice(&funcs[i])
		for j := range extra {
			add(extra[j])
		}
	}
	return out
}

// AllAttrs returns module attributes at top level and in all modules.
// If name is empty, all attributes are returned. Name is matched without "@".
func AllAttrs(a *AST, name string) []Attr {
	if a == nil {
		return nil
	}
	var out []Attr
	appendMatchingAttrs(&out, a.Attrs, name)
	mods := AllModules(a)
	for i := range mods {
		appendMatchingAttrs(&out, mods[i].Attrs, name)
	}
	return out
}

func appendMatchingAttrs(out *[]Attr, attrs []Attr, name string) {
	for i := range attrs {
		if name == "" || attrs[i].Name == name {
			*out = append(*out, attrs[i])
		}
	}
}

// FindCallsByName returns all calls matching name and receiver.
// If receiver is empty, calls with any receiver are matched.
func FindCallsByName(a *AST, receiver, name string) []Call {
	if a == nil {
		return nil
	}
	calls := AllCalls(a)
	var out []Call
	for i := range calls {
		if (receiver == "" || calls[i].Receiver == receiver) && calls[i].Name == name {
			out = append(out, calls[i])
		}
	}
	return out
}

// IsSilentSwallowBody reports whether body is empty, comment-only, or a literal
// no-op / silent-ok expression that discards failure context.
func IsSilentSwallowBody(body string) bool {
	var cleanedLines []string
	for _, line := range strings.Split(body, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		if t := strings.TrimSpace(line); t != "" {
			cleanedLines = append(cleanedLines, t)
		}
	}
	trimmed := strings.Join(cleanedLines, "\n")
	if trimmed == "" {
		return true
	}
	if _, ok := silentSwallowBodies[trimmed]; ok {
		return true
	}
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	inner := trimmed[1 : len(trimmed)-1]
	left, right, ok := strings.Cut(inner, ",")
	if !ok || strings.Contains(right, ",") {
		return false
	}
	normalized := "{" + strings.TrimSpace(left) + ", " + strings.TrimSpace(right) + "}"
	_, ok = silentSwallowBodies[normalized]
	return ok
}

// IsElixirFile reports whether path has an Elixir source extension (.ex or .exs).
func IsElixirFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".ex" || ext == ".exs"
}

// IsCodeClean reports whether a is non-nil and has no parse errors.
func IsCodeClean(a *AST) bool {
	return a != nil && len(a.Errors) == 0
}
