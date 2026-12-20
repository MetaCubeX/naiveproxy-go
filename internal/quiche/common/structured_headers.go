// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/structured_headers.cc in NaiveProxy v154.0.8037.49-5.

package common

import (
	"bytes"
	"math"
	"strconv"
	"strings"
)

// RFC 8941 item, list and dictionary paths of StructuredHeaderSerializer. Priority
// uses the default (non-strict) version, including lenient byte sequences.
// A bare Item holds int64, float64, string, Token, ByteSequence, or bool.
type Item any
type Token string
type ByteSequence string
type Parameter struct {
	Name  string
	Value Item
}

type Parameters []Parameter
type ParameterizedItem struct {
	Item   Item
	Params Parameters
}

type ParameterizedMember struct {
	Member    []ParameterizedItem
	InnerList bool
	Params    Parameters
}

type List []ParameterizedMember

type DictionaryEntry struct {
	Key   string
	Value ParameterizedMember
}

type Dictionary []DictionaryEntry

const (
	upper           = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lower           = "abcdefghijklmnopqrstuvwxyz"
	digits          = "0123456789"
	tokenChars      = digits + lower + upper + "!#$%&'*+-.^_\x60|~:/"
	keyChars        = digits + lower + "_-.*"
	sp              = " "
	ows             = " \t"
	base64Chars     = digits + upper + lower + "+/="
	maxInteger      = 999999999999999
	minInteger      = -999999999999999
	tooLargeDecimal = 1e12 - 0.0005
)

func lenientBase64Decode(s string) (ByteSequence, bool) {
	base64 := s + strings.Repeat("=", (len(s)+3)/4*4-len(s))
	binary, ok := base64Unescape(base64)
	if !ok {
		return "", false
	}
	return binary, true
}

func strictBase64Decode(s string) (ByteSequence, bool) {
	if findFirstNotOf(s, base64Chars) != -1 {
		return "", false
	}
	binary, ok := base64Unescape(s)
	if !ok {
		return "", false
	}
	return binary, true
}

// string_view::find_first_not_of compares octets, including malformed UTF-8.
func findFirstNotOf(s, set string) int {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(set, s[i]) < 0 {
			return i
		}
	}
	return -1
}

func stripLeft(s *string, remove string) {
	i := findFirstNotOf(*s, remove)
	if i == -1 {
		i = len(*s)
	}
	*s = (*s)[i:]
}

// The proxy uses StructuredHeaderParser::kFinal with strict=false.
type structuredHeaderParser struct {
	input string
}

func newStructuredHeaderParser(str string) structuredHeaderParser {
	p := structuredHeaderParser{input: str}
	p.skipWhitespaces()
	return p
}

func (p *structuredHeaderParser) finishParsing() bool {
	p.skipWhitespaces()
	return p.input == ""
}

func (p *structuredHeaderParser) readItem() (ParameterizedItem, bool) {
	item := p.readBareItem()
	if item == nil {
		return ParameterizedItem{}, false
	}
	parameters, ok := p.readParameters()
	if !ok {
		return ParameterizedItem{}, false
	}
	return ParameterizedItem{item, parameters}, true
}

func (p *structuredHeaderParser) readBareItem() Item {
	if p.input == "" {
		return nil
	}
	switch p.input[0] {
	case '"':
		return p.readString()
	case '*':
		return p.readToken()
	case ':':
		return p.readByteSequence()
	case '?':
		return p.readBoolean()
	default:
		if p.input[0] == '-' || asciiIsDigit(p.input[0]) {
			return p.readNumber()
		}
		if asciiIsAlpha(p.input[0]) {
			return p.readToken()
		}
		return nil
	}
}

func (p *structuredHeaderParser) readDictionary() (Dictionary, bool) {
	var members Dictionary
	for p.input != "" {
		key := p.readKey()
		if key == "" {
			return nil, false
		}
		var member ParameterizedMember
		if p.consumeChar('=') {
			var ok bool
			member, ok = p.readItemOrInnerList()
			if !ok {
				return nil, false
			}
		} else {
			parameters, ok := p.readParameters()
			if !ok {
				return nil, false
			}
			member = NewItemMember(true, parameters)
		}

		*members.Index(key) = member
		p.skipOWS()
		if p.input == "" {
			break
		}
		if !p.consumeChar(',') {
			return nil, false
		}
		p.skipOWS()
		if p.input == "" {
			return nil, false
		}
	}
	return members, true
}

func (p *structuredHeaderParser) readItemOrInnerList() (ParameterizedMember, bool) {
	memberIsInnerList := p.input != "" && p.input[0] == '('
	if memberIsInnerList {
		return p.readInnerList()
	}
	item, ok := p.readItem()
	if !ok {
		return ParameterizedMember{}, false
	}
	return NewItemMember(item.Item, item.Params), true
}

func (p *structuredHeaderParser) readParameters() (Parameters, bool) {
	var parameters Parameters
	keys := make(map[string]struct{})
	for p.consumeChar(';') {
		p.skipWhitespaces()
		name := p.readKey()
		if name == "" {
			return nil, false
		}
		_, isDuplicateKey := keys[name]
		keys[name] = struct{}{}
		var value Item = true
		if p.consumeChar('=') {
			item := p.readBareItem()
			if item == nil {
				return nil, false
			}
			value = item
		}
		if isDuplicateKey {
			for i := range parameters {
				if parameters[i].Name == name {
					parameters[i].Value = value
					break
				}
			}
		} else {
			parameters = append(parameters, Parameter{name, value})
		}
	}
	return parameters, true
}

func (p *structuredHeaderParser) readInnerList() (ParameterizedMember, bool) {
	if !p.consumeChar('(') {
		return ParameterizedMember{}, false
	}
	var innerList []ParameterizedItem
	for {
		p.skipWhitespaces()
		if p.consumeChar(')') {
			parameters, ok := p.readParameters()
			if !ok {
				return ParameterizedMember{}, false
			}
			return ParameterizedMember{Member: innerList, InnerList: true, Params: parameters}, true
		}
		item, ok := p.readItem()
		if !ok {
			return ParameterizedMember{}, false
		}
		innerList = append(innerList, item)
		if p.input == "" || p.input[0] != ' ' && p.input[0] != ')' {
			return ParameterizedMember{}, false
		}
	}
}

func (p *structuredHeaderParser) readKey() string {
	if p.input == "" || !asciiIsLower(p.input[0]) && p.input[0] != '*' {
		return ""
	}
	allowedChars := keyChars
	length := findFirstNotOf(p.input, allowedChars)
	if length == -1 {
		length = len(p.input)
	}
	key := p.input[:length]
	p.input = p.input[length:]
	return key
}

func (p *structuredHeaderParser) readToken() Item {
	if p.input == "" || !(asciiIsAlpha(p.input[0]) || p.input[0] == '*') {
		return nil
	}
	length := findFirstNotOf(p.input, tokenChars)
	if length == -1 {
		length = len(p.input)
	}
	token := p.input[:length]
	p.input = p.input[length:]
	return Token(token)
}

func (p *structuredHeaderParser) readNumber() Item {
	isNegative := p.consumeChar('-')
	isDecimal := false
	decimalPosition := 0
	i := 0
	for ; i < len(p.input); i++ {
		if i > 0 && p.input[i] == '.' && !isDecimal {
			isDecimal = true
			decimalPosition = i
			continue
		}
		if !asciiIsDigit(p.input[i]) {
			break
		}
	}
	if i == 0 {
		return nil
	}
	if !isDecimal {
		if i > 15 {
			return nil
		}
	} else {
		if decimalPosition > 12 {
			return nil
		}
		if i-decimalPosition > 4 {
			return nil
		}
		// The non-strict parser accepts a trailing decimal point.
	}

	outputNumberString := p.input[:i]
	p.input = p.input[i:]
	if isDecimal {
		var f float64
		if !simpleAtod(outputNumberString, &f) {
			return nil
		}
		if isNegative {
			return -f
		}
		return f
	}
	var n int64
	if !SimpleAtoi(outputNumberString, &n) {
		return nil
	}
	if isNegative {
		return -n
	}
	return n
}

func (p *structuredHeaderParser) readString() Item {
	var s strings.Builder
	if !p.consumeChar('"') {
		return nil
	}
	for !p.consumeChar('"') {
		i := 0
		for ; i < len(p.input); i++ {
			c := p.input[i]
			if !asciiIsPrint(c) {
				return nil
			}
			if c == '"' || c == '\\' {
				break
			}
		}
		if i == len(p.input) {
			return nil
		}
		s.WriteString(p.input[:i])
		p.input = p.input[i:]
		if p.consumeChar('\\') {
			if p.input == "" {
				return nil
			}
			if p.input[0] != '"' && p.input[0] != '\\' {
				return nil
			}
			s.WriteByte(p.input[0])
			p.input = p.input[1:]
		}
	}
	return s.String()
}

func (p *structuredHeaderParser) readByteSequence() Item {
	const delimiter = ':'
	if !p.consumeChar(delimiter) {
		return nil
	}
	length := strings.IndexByte(p.input, delimiter)
	if length == -1 {
		return nil
	}
	encoded := p.input[:length]
	binary, ok := strictBase64Decode(encoded)
	if !ok {
		binary, ok = lenientBase64Decode(encoded)
	}
	if !ok {
		return nil
	}
	p.input = p.input[length:]
	p.consumeChar(delimiter)
	return binary
}

func (p *structuredHeaderParser) readBoolean() Item {
	if !p.consumeChar('?') {
		return nil
	}
	if p.consumeChar('1') {
		return true
	}
	if p.consumeChar('0') {
		return false
	}
	return nil
}

func (p *structuredHeaderParser) skipWhitespaces() { stripLeft(&p.input, sp) }

func (p *structuredHeaderParser) skipOWS() { stripLeft(&p.input, ows) }

func (p *structuredHeaderParser) consumeChar(expected byte) bool {
	if p.input != "" && p.input[0] == expected {
		p.input = p.input[1:]
		return true
	}
	return false
}

type structuredHeaderSerializer struct {
	output strings.Builder
}

func (s *structuredHeaderSerializer) Output() string { return s.output.String() }

func (s *structuredHeaderSerializer) writeList(value List) bool {
	first := true
	for _, member := range value {
		if !first {
			s.output.WriteString(", ")
		}
		if !s.writeParameterizedMember(member) {
			return false
		}
		first = false
	}
	return true
}

func (s *structuredHeaderSerializer) writeItem(value ParameterizedItem) bool {
	if !s.writeBareItem(value.Item) {
		return false
	}
	return s.writeParameters(value.Params)
}

func (s *structuredHeaderSerializer) writeBareItem(value Item) bool {
	switch v := value.(type) {
	case string:
		s.output.WriteByte('"')
		for i := 0; i < len(v); i++ {
			c := v[i]
			if !asciiIsPrint(c) {
				return false
			}
			if c == '\\' || c == '"' {
				s.output.WriteByte('\\')
			}
			s.output.WriteByte(c)
		}
		s.output.WriteByte('"')
		return true
	case Token:
		if !isValidToken(string(v)) {
			return false
		}
		s.output.WriteString(string(v))
		return true
	case ByteSequence:
		s.output.WriteByte(':')
		s.output.WriteString(base64Escape(v))
		s.output.WriteByte(':')
		return true
	case int64:
		if v > maxInteger || v < minInteger {
			return false
		}
		s.output.WriteString(strconv.FormatInt(v, 10))
		return true
	case float64:
		decimalValue := v
		if math.IsNaN(decimalValue) || math.IsInf(decimalValue, 0) || math.Abs(decimalValue) >= tooLargeDecimal {
			return false
		}
		if decimalValue < 0 {
			s.output.WriteByte('-')
		}
		decimalValue = math.Abs(decimalValue)
		remainder := math.Mod(decimalValue, 0.002)
		if remainder == 0.0005 {
			decimalValue -= 0.0005
		} else if remainder == 0.0015 {
			decimalValue += 0.0005
		} else {
			decimalValue = math.Round(decimalValue*1000.0) / 1000.0
		}
		var buffer [17]byte
		formattedNumber := formatStructuredDecimal(&buffer, decimalValue)
		truncateIndex := len(bytes.TrimRight(formattedNumber, "0")) - 1
		if formattedNumber[truncateIndex] == '.' {
			truncateIndex++
		}
		s.output.Write(formattedNumber[:truncateIndex+1])
		return true
	case bool:
		if v {
			s.output.WriteString("?1")
		} else {
			s.output.WriteString("?0")
		}
		return true
	default:
		return false
	}
}

func (s *structuredHeaderSerializer) writeDictionary(value Dictionary) bool {
	first := true
	for _, entry := range value {
		dictKey, dictValue := entry.Key, entry.Value
		if !first {
			s.output.WriteString(", ")
		}
		if !s.writeKey(dictKey) {
			return false
		}
		first = false
		if !dictValue.InnerList && len(dictValue.Member) != 0 && isBooleanTrue(dictValue.Member[0].Item) {
			if !s.writeParameters(dictValue.Params) {
				return false
			}
		} else {
			s.output.WriteByte('=')
			if !s.writeParameterizedMember(dictValue) {
				return false
			}
		}
	}
	return true
}

func isBooleanTrue(item Item) bool {
	value, ok := item.(bool)
	return ok && value
}

func (s *structuredHeaderSerializer) writeParameterizedMember(value ParameterizedMember) bool {
	if value.InnerList {
		if !s.writeInnerList(value.Member) {
			return false
		}
	} else {
		if len(value.Member) != 1 || !s.writeItem(value.Member[0]) {
			return false
		}
	}
	return s.writeParameters(value.Params)
}

func (s *structuredHeaderSerializer) writeInnerList(value []ParameterizedItem) bool {
	s.output.WriteByte('(')
	first := true
	for _, member := range value {
		if !first {
			s.output.WriteByte(' ')
		}
		if !s.writeItem(member) {
			return false
		}
		first = false
	}
	s.output.WriteByte(')')
	return true
}

func (s *structuredHeaderSerializer) writeParameters(value Parameters) bool {
	for _, param := range value {
		paramName, paramValue := param.Name, param.Value
		s.output.WriteByte(';')
		if !s.writeKey(paramName) {
			return false
		}
		if paramValue == nil || isBooleanTrue(paramValue) {
			continue
		}
		s.output.WriteByte('=')
		if !s.writeBareItem(paramValue) {
			return false
		}
	}
	return true
}

func (s *structuredHeaderSerializer) writeKey(value string) bool {
	if value == "" {
		return false
	}
	if findFirstNotOf(value, keyChars) != -1 {
		return false
	}
	if !asciiIsLower(value[0]) && value[0] != '*' {
		return false
	}
	s.output.WriteString(value)
	return true
}

func isValidToken(str string) bool {
	if str == "" || !(asciiIsAlpha(str[0]) || str[0] == '*') {
		return false
	}
	if findFirstNotOf(str, tokenChars) != -1 {
		return false
	}
	return true
}

func NewItemMember(id Item, ps Parameters) ParameterizedMember {
	return ParameterizedMember{Member: []ParameterizedItem{{Item: id}}, InnerList: false, Params: ps}
}

func (m *ParameterizedMember) GetWithParamsIfItem() (Item, Parameters, bool) {
	if m.InnerList || len(m.Member) == 0 {
		return nil, nil, false
	}
	return m.Member[0].Item, m.Params, true
}

// Index is Dictionary::operator[](absl::string_view), including insertion
// of an empty member when the key does not yet exist.
func (members *Dictionary) Index(key string) *ParameterizedMember {
	if it := members.find(key); it != nil {
		return &it.Value
	}
	*members = append(*members, DictionaryEntry{Key: key})
	return &(*members)[len(*members)-1].Value
}

func (members Dictionary) find(key string) *DictionaryEntry {
	for i := range members {
		if members[i].Key == key {
			return &members[i]
		}
	}
	return nil
}

func ParseDictionary(str string) (Dictionary, bool) {
	parser := newStructuredHeaderParser(str)
	dictionary, ok := parser.readDictionary()
	if ok && parser.finishParsing() {
		return dictionary, true
	}
	return nil, false
}

func SerializeItem(value Item) (string, bool) {
	var s structuredHeaderSerializer
	if s.writeBareItem(value) {
		return s.Output(), true
	}
	return "", false
}

func SerializeList(value List) (string, bool) {
	var s structuredHeaderSerializer
	if s.writeList(value) {
		return s.Output(), true
	}
	return "", false
}

func SerializeDictionary(value Dictionary) (string, bool) {
	var s structuredHeaderSerializer
	if s.writeDictionary(value) {
		return s.Output(), true
	}
	return "", false
}
