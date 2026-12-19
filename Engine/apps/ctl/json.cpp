/*
 * Copyright 2026 Archival, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "stdafx.h"
#include "json.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

std::string Utf16ToUtf8(const std::wstring &text)
{
    if (text.empty())
        return std::string();
    int len = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), NULL, 0, NULL, NULL);
    if (len <= 0)
        return std::string();
    std::string out((size_t)len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), &out[0], len, NULL, NULL);
    return out;
}

std::wstring Utf8ToUtf16(const std::string &text)
{
    if (text.empty())
        return std::wstring();
    int len = MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(), NULL, 0);
    if (len <= 0)
        return std::wstring();
    std::wstring out((size_t)len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(), &out[0], len);
    return out;
}

Json::Json(const wchar_t *v) : m_type(Type::String), m_string(Utf16ToUtf8(v ? v : L""))
{
}

Json::Json(const std::wstring &v) : m_type(Type::String), m_string(Utf16ToUtf8(v))
{
}

bool Json::AsBool(bool def) const
{
    return m_type == Type::Bool ? m_bool : def;
}

long long Json::AsInt(long long def) const
{
    if (m_type == Type::Int)
        return m_int;
    if (m_type == Type::Double && m_double >= -9.2e18 && m_double <= 9.2e18)
        return (long long)m_double;
    return def;
}

double Json::AsDouble(double def) const
{
    if (m_type == Type::Double)
        return m_double;
    if (m_type == Type::Int)
        return (double)m_int;
    return def;
}

const std::string &Json::AsString() const
{
    static const std::string empty;
    return m_type == Type::String ? m_string : empty;
}

std::wstring Json::AsWString() const
{
    return Utf8ToUtf16(AsString());
}

size_t Json::Size() const
{
    return (m_type == Type::Array || m_type == Type::Object) ? m_items.size() : 0;
}

const Json &Json::At(size_t index) const
{
    static const Json null;
    if (m_type != Type::Array || index >= m_items.size())
        return null;
    return m_items[index];
}

void Json::Push(const Json &value)
{
    if (m_type != Type::Array) {
        *this = MakeArray();
    }
    m_items.push_back(value);
}

const Json *Json::Find(const std::string &key) const
{
    if (m_type != Type::Object)
        return NULL;
    for (size_t i = 0; i < m_keys.size(); ++i) {
        if (m_keys[i] == key)
            return &m_items[i];
    }
    return NULL;
}

const Json &Json::Get(const std::string &key) const
{
    static const Json null;
    const Json *found = Find(key);
    return found ? *found : null;
}

Json &Json::operator[](const std::string &key)
{
    if (m_type != Type::Object) {
        *this = MakeObject();
    }
    for (size_t i = 0; i < m_keys.size(); ++i) {
        if (m_keys[i] == key)
            return m_items[i];
    }
    m_keys.push_back(key);
    m_items.push_back(Json());
    return m_items.back();
}

static void Json_DumpString(std::string &out, const std::string &text)
{
    static const char hex[] = "0123456789abcdef";

    out += '"';
    for (size_t i = 0; i < text.size(); ++i) {
        unsigned char c = (unsigned char)text[i];
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b";  break;
        case '\f': out += "\\f";  break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out += hex[c >> 4];
                out += hex[c & 15];
            } else
                out += (char)c;
        }
    }
    out += '"';
}

void Json::DumpTo(std::string &out) const
{
    char buf[64];

    switch (m_type) {
    case Type::Null:
        out += "null";
        break;

    case Type::Bool:
        out += m_bool ? "true" : "false";
        break;

    case Type::Int:
        sprintf_s(buf, sizeof(buf), "%lld", m_int);
        out += buf;
        break;

    case Type::Double:
        if (_isnan(m_double) || ! _finite(m_double))
            out += "null";
        else {
            sprintf_s(buf, sizeof(buf), "%.17g", m_double);
            out += buf;
        }
        break;

    case Type::String:
        Json_DumpString(out, m_string);
        break;

    case Type::Array:
        out += '[';
        for (size_t i = 0; i < m_items.size(); ++i) {
            if (i)
                out += ',';
            m_items[i].DumpTo(out);
        }
        out += ']';
        break;

    case Type::Object:
        out += '{';
        for (size_t i = 0; i < m_items.size(); ++i) {
            if (i)
                out += ',';
            Json_DumpString(out, m_keys[i]);
            out += ':';
            m_items[i].DumpTo(out);
        }
        out += '}';
        break;
    }
}

std::string Json::Dump() const
{
    std::string out;
    DumpTo(out);
    return out;
}

namespace {
class JsonParser
{
public:

    JsonParser(const std::string &text) : m_text(text), m_pos(0) {}

    bool ParseDocument(Json &out, std::string &error)
    {
        SkipSpace();
        if (! ParseValue(out, 0)) {
            error = m_error.empty() ? "invalid JSON" : m_error;
            return false;
        }
        SkipSpace();
        if (m_pos != m_text.size()) {
            error = "unexpected text after the JSON value";
            return false;
        }
        return true;
    }

private:

    static const int MaxDepth = 64;

    bool Fail(const char *message)
    {
        if (m_error.empty()) {
            char buf[160];
            sprintf_s(buf, sizeof(buf), "%s at offset %zu", message, m_pos);
            m_error = buf;
        }
        return false;
    }

    void SkipSpace()
    {
        while (m_pos < m_text.size()) {
            char c = m_text[m_pos];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                ++m_pos;
            else
                break;
        }
    }

    bool Literal(const char *word)
    {
        size_t len = strlen(word);
        if (m_text.compare(m_pos, len, word) != 0)
            return Fail("invalid literal");
        m_pos += len;
        return true;
    }

    bool ParseValue(Json &out, int depth)
    {
        if (depth > MaxDepth)
            return Fail("JSON nested too deeply");
        if (m_pos >= m_text.size())
            return Fail("unexpected end of JSON");

        char c = m_text[m_pos];

        if (c == '{')
            return ParseObject(out, depth);
        if (c == '[')
            return ParseArray(out, depth);
        if (c == '"') {
            std::string s;
            if (! ParseString(s))
                return false;
            out = Json(s);
            return true;
        }
        if (c == 't') {
            if (! Literal("true"))
                return false;
            out = Json(true);
            return true;
        }
        if (c == 'f') {
            if (! Literal("false"))
                return false;
            out = Json(false);
            return true;
        }
        if (c == 'n') {
            if (! Literal("null"))
                return false;
            out = Json();
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9'))
            return ParseNumber(out);

        return Fail("unexpected character");
    }

    bool ParseObject(Json &out, int depth)
    {
        out = Json::MakeObject();
        ++m_pos;
        SkipSpace();
        if (m_pos < m_text.size() && m_text[m_pos] == '}') {
            ++m_pos;
            return true;
        }
        for (;;) {
            SkipSpace();
            if (m_pos >= m_text.size() || m_text[m_pos] != '"')
                return Fail("expected a key");
            std::string key;
            if (! ParseString(key))
                return false;
            SkipSpace();
            if (m_pos >= m_text.size() || m_text[m_pos] != ':')
                return Fail("expected ':'");
            ++m_pos;
            SkipSpace();
            Json value;
            if (! ParseValue(value, depth + 1))
                return false;
            out[key] = value;
            SkipSpace();
            if (m_pos >= m_text.size())
                return Fail("unexpected end of object");
            if (m_text[m_pos] == ',') {
                ++m_pos;
                continue;
            }
            if (m_text[m_pos] == '}') {
                ++m_pos;
                return true;
            }
            return Fail("expected ',' or '}'");
        }
    }

    bool ParseArray(Json &out, int depth)
    {
        out = Json::MakeArray();
        ++m_pos;
        SkipSpace();
        if (m_pos < m_text.size() && m_text[m_pos] == ']') {
            ++m_pos;
            return true;
        }
        for (;;) {
            SkipSpace();
            Json value;
            if (! ParseValue(value, depth + 1))
                return false;
            out.Push(value);
            SkipSpace();
            if (m_pos >= m_text.size())
                return Fail("unexpected end of array");
            if (m_text[m_pos] == ',') {
                ++m_pos;
                continue;
            }
            if (m_text[m_pos] == ']') {
                ++m_pos;
                return true;
            }
            return Fail("expected ',' or ']'");
        }
    }

    bool ParseHex4(unsigned int &out)
    {
        if (m_pos + 4 > m_text.size())
            return Fail("short \\u escape");
        out = 0;
        for (int i = 0; i < 4; ++i) {
            char c = m_text[m_pos++];
            out <<= 4;
            if (c >= '0' && c <= '9')
                out |= (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f')
                out |= (unsigned int)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                out |= (unsigned int)(c - 'A' + 10);
            else
                return Fail("bad \\u escape");
        }
        return true;
    }

    static void AppendUtf8(std::string &out, unsigned int cp)
    {
        if (cp < 0x80)
            out += (char)cp;
        else if (cp < 0x800) {
            out += (char)(0xC0 | (cp >> 6));
            out += (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += (char)(0xE0 | (cp >> 12));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        } else {
            out += (char)(0xF0 | (cp >> 18));
            out += (char)(0x80 | ((cp >> 12) & 0x3F));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
    }

    bool ParseString(std::string &out)
    {
        ++m_pos;
        while (m_pos < m_text.size()) {
            unsigned char c = (unsigned char)m_text[m_pos++];
            if (c == '"')
                return true;
            if (c < 0x20)
                return Fail("control character in string");
            if (c != '\\') {
                out += (char)c;
                continue;
            }
            if (m_pos >= m_text.size())
                return Fail("unexpected end of string");
            char e = m_text[m_pos++];
            switch (e) {
            case '"':  out += '"';  break;
            case '\\': out += '\\'; break;
            case '/':  out += '/';  break;
            case 'b':  out += '\b'; break;
            case 'f':  out += '\f'; break;
            case 'n':  out += '\n'; break;
            case 'r':  out += '\r'; break;
            case 't':  out += '\t'; break;
            case 'u': {
                unsigned int cp;
                if (! ParseHex4(cp))
                    return false;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    unsigned int lo;
                    if (m_pos + 2 > m_text.size() || m_text[m_pos] != '\\' || m_text[m_pos + 1] != 'u')
                        return Fail("unpaired surrogate");
                    m_pos += 2;
                    if (! ParseHex4(lo))
                        return false;
                    if (lo < 0xDC00 || lo > 0xDFFF)
                        return Fail("unpaired surrogate");
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                } else if (cp >= 0xDC00 && cp <= 0xDFFF)
                    return Fail("unpaired surrogate");
                AppendUtf8(out, cp);
                break;
            }
            default:
                return Fail("bad escape");
            }
        }
        return Fail("unterminated string");
    }

    bool ParseNumber(Json &out)
    {
        size_t start = m_pos;
        bool is_int = true;

        if (m_text[m_pos] == '-')
            ++m_pos;
        if (m_pos >= m_text.size() || m_text[m_pos] < '0' || m_text[m_pos] > '9')
            return Fail("bad number");
        while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9')
            ++m_pos;
        if (m_pos < m_text.size() && m_text[m_pos] == '.') {
            is_int = false;
            ++m_pos;
            if (m_pos >= m_text.size() || m_text[m_pos] < '0' || m_text[m_pos] > '9')
                return Fail("bad number");
            while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9')
                ++m_pos;
        }
        if (m_pos < m_text.size() && (m_text[m_pos] == 'e' || m_text[m_pos] == 'E')) {
            is_int = false;
            ++m_pos;
            if (m_pos < m_text.size() && (m_text[m_pos] == '+' || m_text[m_pos] == '-'))
                ++m_pos;
            if (m_pos >= m_text.size() || m_text[m_pos] < '0' || m_text[m_pos] > '9')
                return Fail("bad number");
            while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9')
                ++m_pos;
        }

        std::string number = m_text.substr(start, m_pos - start);

        if (is_int && number.size() <= 18) {
            out = Json(_strtoi64(number.c_str(), NULL, 10));
        } else if (is_int && number.size() <= 20) {
            errno = 0;
            long long v = _strtoi64(number.c_str(), NULL, 10);
            if (errno == ERANGE)
                out = Json(strtod(number.c_str(), NULL));
            else
                out = Json(v);
        } else
            out = Json(strtod(number.c_str(), NULL));
        return true;
    }

    const std::string &m_text;
    size_t m_pos;
    std::string m_error;
};
}

bool Json::Parse(const std::string &text, Json &out, std::string &error)
{
    JsonParser parser(text);
    return parser.ParseDocument(out, error);
}
