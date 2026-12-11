// SHA-256 conformance: the FIPS 180-2 known answers, plus a differential check of the
// accelerated block function (ARMv8 SHA instructions, where the CPU has them) against the
// portable rounds on every length 0..1100, both as one Update and as random-sized splits.
// On a target without an accelerated path both arms run the portable code and the
// differential half is trivially equal; the known answers still apply.

#include "aws_sha256.hpp"

#include <algorithm>
#include <cstdio>
#include <random>
#include <string>

using aws_sigv4::Sha256;

static std::string Hash(const std::string &data, bool portable, std::mt19937 &rng, bool split) {
	Sha256::PortableOnly() = portable;
	Sha256 hasher;
	if (!split) {
		hasher.Update(data);
	} else {
		size_t pos = 0;
		while (pos < data.size()) {
			size_t take = std::min<size_t>(data.size() - pos, rng() % 200);
			hasher.Update(data.data() + pos, take);
			pos += take;
		}
	}
	auto out = aws_sigv4::ToHex(hasher.Finish());
	Sha256::PortableOnly() = false;
	return out;
}

int main() {
	std::mt19937 rng(42);
	struct KnownAnswer {
		std::string input;
		const char *hex;
	};
	const KnownAnswer known[] = {
	    {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	    {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
	    {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
	     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
	    {std::string(1000000, 'a'), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"}};
	int failures = 0;
	for (auto &entry : known) {
		for (bool portable : {false, true}) {
			for (bool split : {false, true}) {
				auto got = Hash(entry.input, portable, rng, split);
				if (got != entry.hex) {
					std::printf("known answer FAILED (portable=%d split=%d, %zu bytes): %s\n", portable, split,
					            entry.input.size(), got.c_str());
					failures++;
				}
			}
		}
	}
	for (size_t len = 0; len <= 1100; len++) {
		std::string data(len, '\0');
		for (auto &c : data) {
			c = static_cast<char>(rng());
		}
		for (bool split : {false, true}) {
			if (Hash(data, false, rng, split) != Hash(data, true, rng, split)) {
				std::printf("accelerated != portable for %zu bytes (split=%d)\n", len, split);
				failures++;
			}
		}
	}
	std::printf("sha256: %d failure(s)\n", failures);
	return failures == 0 ? 0 : 1;
}
