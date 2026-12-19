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

import "fmt"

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
