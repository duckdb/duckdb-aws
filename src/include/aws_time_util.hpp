#pragma once

// ISO 8601 / RFC 3339 timestamps as they appear in AWS credential documents: credential_process
// output, the SSO token cache, IMDS and container responses, STS XML. Header-only, no I/O.

#include <cstdint>
#include <string>

namespace aws_time {

inline int64_t DaysFromCivil(int64_t y, unsigned m, unsigned d) {
	y -= m <= 2;
	const int64_t era = (y >= 0 ? y : y - 399) / 400;
	const unsigned yoe = static_cast<unsigned>(y - era * 400);
	const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

//! Parses "YYYY-MM-DDTHH:MM:SS[.fff][Z|+HH:MM|-HH:MM]" (also with a space instead of 'T', and
//! the "UTC" suffix the SSO cache used to write). Returns false when it is not one.
inline bool ParseIso8601(const std::string &text, int64_t &epoch_ms) {
	auto digits = [&](size_t pos, size_t count, int64_t &out) {
		if (pos + count > text.size()) {
			return false;
		}
		out = 0;
		for (size_t i = pos; i < pos + count; i++) {
			if (text[i] < '0' || text[i] > '9') {
				return false;
			}
			out = out * 10 + (text[i] - '0');
		}
		return true;
	};
	int64_t y, mo, d, h, mi, s;
	if (!digits(0, 4, y) || text.size() < 19 || text[4] != '-' || !digits(5, 2, mo) || text[7] != '-' ||
	    !digits(8, 2, d) || (text[10] != 'T' && text[10] != 't' && text[10] != ' ') || !digits(11, 2, h) ||
	    text[13] != ':' || !digits(14, 2, mi) || text[16] != ':' || !digits(17, 2, s)) {
		return false;
	}
	if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || s > 60) {
		return false;
	}
	// The day must exist in that month (botocore rejects "2024-02-30"; DaysFromCivil would
	// silently roll it over into March).
	static const int64_t days_in_month[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
	bool leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
	if (d > (mo == 2 && leap ? 29 : days_in_month[mo - 1])) {
		return false;
	}
	size_t pos = 19;
	int64_t millis = 0;
	if (pos < text.size() && text[pos] == '.') {
		pos++;
		int64_t scale = 100;
		while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
			millis += (text[pos] - '0') * scale;
			scale /= 10;
			pos++;
		}
	}
	int64_t offset_seconds = 0;
	if (pos < text.size()) {
		auto rest = text.substr(pos);
		if (rest == "Z" || rest == "z" || rest == "UTC" || rest == " UTC") {
		} else if ((rest[0] == '+' || rest[0] == '-') && rest.size() >= 6 && rest[3] == ':') {
			int64_t oh, om;
			if (!digits(pos + 1, 2, oh) || !digits(pos + 4, 2, om)) {
				return false;
			}
			offset_seconds = (oh * 3600 + om * 60) * (rest[0] == '+' ? 1 : -1);
		} else {
			return false;
		}
	}
	int64_t days = DaysFromCivil(y, static_cast<unsigned>(mo), static_cast<unsigned>(d));
	epoch_ms = ((days * 86400 + h * 3600 + mi * 60 + s) - offset_seconds) * 1000 + millis;
	return true;
}

//! "YYYY-MM-DDTHH:MM:SSZ" for epoch milliseconds (sub-second part dropped).
inline std::string FormatIso8601(int64_t epoch_ms) {
	int64_t secs_total = epoch_ms >= 0 ? epoch_ms / 1000 : (epoch_ms - 999) / 1000;
	int64_t days = secs_total >= 0 ? secs_total / 86400 : (secs_total - 86399) / 86400;
	int64_t secs = secs_total - days * 86400;
	int64_t z = days + 719468;
	int64_t era = (z >= 0 ? z : z - 146096) / 146097;
	int64_t doe = z - era * 146097;
	int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	int64_t y = yoe + era * 400;
	int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	int64_t mp = (5 * doy + 2) / 153;
	int64_t d = doy - (153 * mp + 2) / 5 + 1;
	int64_t m = mp < 10 ? mp + 3 : mp - 9;
	y += (m <= 2);
	auto pad = [](int64_t v, size_t width) {
		auto s = std::to_string(v);
		return s.size() < width ? std::string(width - s.size(), '0') + s : s;
	};
	return pad(y, 4) + "-" + pad(m, 2) + "-" + pad(d, 2) + "T" + pad(secs / 3600, 2) + ":" + pad((secs / 60) % 60, 2) +
	       ":" + pad(secs % 60, 2) + "Z";
}

//! RFC 822 / RFC 7231 IMF-fixdate, "Sun, 06 Nov 1994 08:49:37 GMT" (what HTTP headers carry).
inline std::string FormatRfc822(int64_t epoch_ms) {
	int64_t secs_total = epoch_ms >= 0 ? epoch_ms / 1000 : (epoch_ms - 999) / 1000;
	int64_t days = secs_total >= 0 ? secs_total / 86400 : (secs_total - 86399) / 86400;
	static const char *weekdays[] = {"Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"};
	static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
	auto iso = FormatIso8601(epoch_ms); // YYYY-MM-DDTHH:MM:SSZ
	int64_t weekday = ((days % 7) + 7) % 7;
	int month = std::stoi(iso.substr(5, 2));
	return std::string(weekdays[weekday]) + ", " + iso.substr(8, 2) + " " + months[month - 1] + " " + iso.substr(0, 4) +
	       " " + iso.substr(11, 8) + " GMT";
}

//! Parses RFC 822 / RFC 7231 IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT"). As lax as the
//! SDK's RFC822DateParser where real traffic needs it - proxies and S3-compatible servers
//! (minio) emit RFC 5322 variants: the weekday is optional (the SDK requires it), the day
//! may be 1 or 2 digits, the year 4 or 2 digits (2-digit means 20xx, as the SDK read it),
//! the zone is case-insensitive GMT/UTC/UCT, 'Z', or a numeric '+HHMM'/'-HHMM' offset.
//! The SDK's silent local-time fallback for other zone names (EST, CET...) is deliberately
//! NOT ported: those stay parse failures rather than host-timezone-dependent values. A
//! nonzero numeric offset is applied arithmetically (the SDK mis-read those as local time).
//! Returns false when the text is not an RFC 822 date.
inline bool ParseRfc822(const std::string &text, int64_t &epoch_ms) {
	size_t pos = 0;
	auto comma = text.find(',');
	if (comma != std::string::npos && comma <= 9) {
		pos = comma + 1;
	}
	while (pos < text.size() && text[pos] == ' ') {
		pos++;
	}
	// 1-2 digit day, then a space.
	auto number_until_space = [&](size_t &at, size_t min_digits, size_t max_digits, int64_t &out) {
		size_t start = at;
		out = 0;
		while (at < text.size() && text[at] >= '0' && text[at] <= '9') {
			out = out * 10 + (text[at] - '0');
			at++;
		}
		auto count = at - start;
		if (count < min_digits || count > max_digits || at >= text.size() || text[at] != ' ') {
			return false;
		}
		at++; // the space
		return true;
	};
	int64_t d, y, h, mi, s;
	if (!number_until_space(pos, 1, 2, d)) {
		return false;
	}
	static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
	int64_t month = 0;
	auto name = text.substr(pos, 3);
	for (int i = 0; i < 12; i++) {
		if (name == months[i]) {
			month = i + 1;
			break;
		}
	}
	if (!month || pos + 3 >= text.size() || text[pos + 3] != ' ') {
		return false;
	}
	pos += 4;
	// 4-digit year, or the SDK's 2-digit form ("94" meant 2094 to it, not 1994).
	if (!number_until_space(pos, 2, 4, y)) {
		return false;
	}
	if (y < 100) {
		y += 2000;
	}
	auto digits = [&](size_t at, size_t count, int64_t &out) {
		if (at + count > text.size()) {
			return false;
		}
		out = 0;
		for (size_t i = at; i < at + count; i++) {
			if (text[i] < '0' || text[i] > '9') {
				return false;
			}
			out = out * 10 + (text[i] - '0');
		}
		return true;
	};
	if (!digits(pos, 2, h) || pos + 7 >= text.size() || text[pos + 2] != ':' || !digits(pos + 3, 2, mi) ||
	    text[pos + 5] != ':' || !digits(pos + 6, 2, s)) {
		return false;
	}
	auto zone = text.substr(pos + 8);
	while (!zone.empty() && zone.front() == ' ') {
		zone.erase(0, 1);
	}
	while (!zone.empty() && zone.back() == ' ') {
		zone.pop_back();
	}
	int64_t offset_seconds = 0;
	auto ieq = [](const std::string &a, const char *b) {
		size_t len = 0;
		while (b[len]) {
			len++;
		}
		if (a.size() != len) {
			return false;
		}
		for (size_t i = 0; i < len; i++) {
			char ca = a[i] >= 'a' && a[i] <= 'z' ? static_cast<char>(a[i] - 32) : a[i];
			if (ca != b[i]) {
				return false;
			}
		}
		return true;
	};
	if (ieq(zone, "GMT") || ieq(zone, "UTC") || ieq(zone, "UCT") || ieq(zone, "Z")) {
		// UTC, nothing to add.
	} else if (zone.size() == 5 && (zone[0] == '+' || zone[0] == '-')) {
		int64_t oh, om;
		auto zone_digits = [&](size_t at, int64_t &out) {
			out = 0;
			for (size_t i = at; i < at + 2; i++) {
				if (zone[i] < '0' || zone[i] > '9') {
					return false;
				}
				out = out * 10 + (zone[i] - '0');
			}
			return true;
		};
		if (!zone_digits(1, oh) || !zone_digits(3, om) || oh > 23 || om > 59) {
			return false;
		}
		offset_seconds = (oh * 3600 + om * 60) * (zone[0] == '+' ? 1 : -1);
	} else {
		return false;
	}
	if (month < 1 || month > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) {
		return false;
	}
	epoch_ms =
	    ((DaysFromCivil(y, static_cast<unsigned>(month), static_cast<unsigned>(d)) * 86400 + h * 3600 + mi * 60 + s) -
	     offset_seconds) *
	    1000;
	return true;
}

} // namespace aws_time
