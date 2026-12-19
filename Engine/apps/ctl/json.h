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

#pragma once

#include <string>
#include <vector>

class Json
{
public:

    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Json() : m_type(Type::Null) {}
    Json(std::nullptr_t) : m_type(Type::Null) {}
    Json(bool v) : m_type(Type::Bool), m_bool(v) {}
    Json(int v) : m_type(Type::Int), m_int(v) {}
    Json(unsigned int v) : m_type(Type::Int), m_int(v) {}
    Json(long v) : m_type(Type::Int), m_int(v) {}
    Json(unsigned long v) : m_type(Type::Int), m_int(v) {}
    Json(long long v) : m_type(Type::Int), m_int(v) {}
    Json(unsigned long long v) : m_type(Type::Int), m_int((long long)v) {}
    Json(double v) : m_type(Type::Double), m_double(v) {}
    Json(const char *v) : m_type(Type::String), m_string(v ? v : "") {}
    Json(const std::string &v) : m_type(Type::String), m_string(v) {}
    Json(const wchar_t *v);
    Json(const std::wstring &v);

    static Json MakeArray()  { Json j; j.m_type = Type::Array;  return j; }
    static Json MakeObject() { Json j; j.m_type = Type::Object; return j; }

    Type GetType() const { return m_type; }
    bool IsNull() const { return m_type == Type::Null; }
    bool IsBool() const { return m_type == Type::Bool; }
    bool IsNumber() const { return m_type == Type::Int || m_type == Type::Double; }
    bool IsInt() const { return m_type == Type::Int; }
    bool IsString() const { return m_type == Type::String; }
    bool IsArray() const { return m_type == Type::Array; }
    bool IsObject() const { return m_type == Type::Object; }

    bool AsBool(bool def = false) const;
    long long AsInt(long long def = 0) const;
    double AsDouble(double def = 0) const;
    const std::string &AsString() const;
    std::wstring AsWString() const;

    size_t Size() const;
    const Json &At(size_t index) const;
    void Push(const Json &value);

    const Json *Find(const std::string &key) const;
    const Json &Get(const std::string &key) const;
    Json &operator[](const std::string &key);
    const std::vector<std::string> &Keys() const { return m_keys; }

    std::string Dump() const;

    static bool Parse(const std::string &text, Json &out, std::string &error);

private:

    void DumpTo(std::string &out) const;

    Type m_type;
    bool m_bool = false;
    long long m_int = 0;
    double m_double = 0;
    std::string m_string;
    std::vector<Json> m_items;
    std::vector<std::string> m_keys;
};

std::string Utf16ToUtf8(const std::wstring &text);
std::wstring Utf8ToUtf16(const std::string &text);
