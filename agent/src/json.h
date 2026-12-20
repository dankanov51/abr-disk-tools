// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The little JSON the agent speaks with the backup server: a value type, a
// parser for the server's answers and a writer for the agent's reports. Only
// what those need -- numbers are doubles, strings are UTF-8.

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace abr::agent::json {

class Value;
using Array = std::vector<Value>;
using Object = std::map<std::string, Value>;

class Value {
public:
    Value() = default;
    Value(std::nullptr_t) {}
    Value(bool value) : data_(value) {}
    Value(int value) : data_(static_cast<double>(value)) {}
    Value(std::int64_t value) : data_(static_cast<double>(value)) {}
    Value(std::uint64_t value) : data_(static_cast<double>(value)) {}
    Value(double value) : data_(value) {}
    Value(const char* value) : data_(std::string(value)) {}
    Value(std::string value) : data_(std::move(value)) {}
    Value(Array value) : data_(std::make_shared<Array>(std::move(value))) {}
    Value(Object value) : data_(std::make_shared<Object>(std::move(value))) {}

    bool isNull() const { return std::holds_alternative<std::monostate>(data_); }
    bool isBool() const { return std::holds_alternative<bool>(data_); }
    bool isNumber() const { return std::holds_alternative<double>(data_); }
    bool isString() const { return std::holds_alternative<std::string>(data_); }
    bool isArray() const { return std::holds_alternative<std::shared_ptr<Array>>(data_); }
    bool isObject() const { return std::holds_alternative<std::shared_ptr<Object>>(data_); }

    bool asBool() const { return std::get<bool>(data_); }
    double asNumber() const { return std::get<double>(data_); }
    const std::string& asString() const { return std::get<std::string>(data_); }
    const Array& asArray() const { return *std::get<std::shared_ptr<Array>>(data_); }
    const Object& asObject() const { return *std::get<std::shared_ptr<Object>>(data_); }

    // The member named key of an object; nullptr when this is not an object or has no such member.
    const Value* find(std::string_view key) const;
    // The member's string, or nothing when it is missing or not a string.
    std::optional<std::string> stringAt(std::string_view key) const;
    // The member's number, or nothing when it is missing or not a number.
    std::optional<double> numberAt(std::string_view key) const;

private:
    std::variant<std::monostate, bool, double, std::string, std::shared_ptr<Array>, std::shared_ptr<Object>> data_;
};

struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Parses one JSON document; throws ParseError on anything else, trailing text included.
Value parse(std::string_view text);

// Writes compact JSON. Strings are taken as UTF-8 and written as they are, with only what JSON requires escaped.
std::string write(const Value& value);

} // namespace abr::agent::json
