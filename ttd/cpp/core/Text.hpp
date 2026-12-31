#ifndef YRX_TTD_CORE_TEXT_HPP
#define YRX_TTD_CORE_TEXT_HPP

#include <string>
#include <string_view>

namespace yrxttd {
    // UTF-8 is what the public C ABI speaks and what the TTD and YARA sides expect for paths, so
    // these are the only two conversions the library performs. Both return an empty string for
    // empty input and drop invalid sequences rather than throwing.
    std::string wideToUtf8(std::wstring_view text);
    std::wstring utf8ToWide(std::string_view text);
}

#endif
