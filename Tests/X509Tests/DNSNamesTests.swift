//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCertificates open source project
//
// Copyright (c) 2023 Apple Inc. and the SwiftCertificates project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCertificates project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import XCTest
import SwiftASN1
@testable import X509

final class DNSNamesTests: XCTestCase {
    // This test data has been borrowed from the Rust webpki project.
    static let fixtures: [(String, String, NameConstraintValidationResultExpectation)] = [
        ("", "a", .cannotProcess),
        ("a", "a", .match),
        ("b", "a", .noMatch),
        ("*.b.a", "c.b.a", .noMatch),
        ("*.b.a", "b.a", .match),
        ("*.b.a", "b.a.", .match),
        // Wildcard not in leftmost label
        ("d.c.b.a", "d.c.b.a", .match),
        ("d.*.b.a", "d.c.b.a", .cannotProcess),
        ("d.c*.b.a", "d.c.b.a", .cannotProcess),
        ("d.c*.b.a", "d.cc.b.a", .cannotProcess),
        // case sensitivity
        (
            "abcdefghijklmnopqrstuvwxyz",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            .match
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "abcdefghijklmnopqrstuvwxyz",
            .match
        ),
        ("aBc", "Abc", .match),
        // digits
        ("a1", "a1", .match),
        // A trailing dot indicates an absolute name, and absolute names can match
        // relative names, and vice-versa.
        ("example", "example", .match),
        ("example.", "example.", .noMatch),
        ("example", "example.", .match),
        ("example.", "example", .noMatch),
        ("example.com", "example.com", .match),
        ("example.com.", "example.com.", .noMatch),
        ("example.com", "example.com.", .match),
        ("example.com.", "example.com", .noMatch),
        ("example.com..", "example.com.", .cannotProcess),
        ("example.com..", "example.com", .cannotProcess),
        ("example.com...", "example.com.", .cannotProcess),
        // xn-- IDN prefix
        ("x*.b.a", "xa.b.a", .cannotProcess),
        ("x*.b.a", "xna.b.a", .cannotProcess),
        ("x*.b.a", "xn-a.b.a", .cannotProcess),
        ("x*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn-*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn--*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn-*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn--*.b.a", "xn--a.b.a", .cannotProcess),
        ("xn---*.b.a", "xn--a.b.a", .cannotProcess),
        // "*" cannot expand to nothing.
        ("c*.b.a", "c.b.a", .cannotProcess),
        // --------------------------------------------------------------------------
        // The rest of these are test cases adapted from Chromium's
        // x509_certificate_unittest.cc. The parameter order is the opposite in
        // Chromium's tests. Also, they some tests were modified to fit into this
        // framework or due to intentional differences between mozilla::pkix and
        // Chromium.
        ("foo.com", "foo.com", .match),
        ("f", "f", .match),
        ("i", "h", .noMatch),
        ("*.foo.com", "bar.foo.com", .noMatch),
        ("*.test.fr", "www.test.fr", .noMatch),
        ("*.test.FR", "wwW.tESt.fr", .noMatch),
        (".uk", "f.uk", .cannotProcess),
        ("?.bar.foo.com", "w.bar.foo.com", .cannotProcess),
        ("(www|ftp).foo.com", "www.foo.com", .cannotProcess),  // regex!
        ("www.foo.com\0", "www.foo.com", .cannotProcess),
        ("www.foo.com\0*.foo.com", "www.foo.com", .cannotProcess),
        ("ww.house.example", "www.house.example", .noMatch),
        ("www.test.org", "test.org", .match),
        ("*.test.org", "test.org", .match),
        ("*.org", "test.org", .cannotProcess),
        // '*' must be the only character in the wildcard label
        ("w*.bar.foo.com", ".bar.foo.com", .cannotProcess),
        ("ww*ww.bar.foo.com", ".bar.foo.com", .cannotProcess),
        ("ww*ww.bar.foo.com", ".bar.foo.com", .cannotProcess),
        ("w*w.bar.foo.com", ".bar.foo.com", .cannotProcess),
        ("w*w.bar.foo.c0m", ".bar.foo.com", .cannotProcess),
        ("wa*.bar.foo.com", ".bar.foo.com", .cannotProcess),
        ("*Ly.bar.foo.com", ".bar.foo.com", .cannotProcess),
        ("*.test.de", "www.test.co.jp", .noMatch),
        ("*.jp", "www.test.co.jp", .cannotProcess),
        ("www.test.co.uk", "www.test.co.jp", .noMatch),
        ("www.*.co.jp", "www.test.co.jp", .cannotProcess),
        ("www.bar.foo.com", "www.bar.foo.com", .match),
        ("*.foo.com", "www.bar.foo.com", .noMatch),
        ("*.*.foo.com", "www.bar.foo.com", .cannotProcess),
        ("www.bath.org", "www.bath.org", .match),

        // IDN tests
        (
            "xn--poema-9qae5a.com.br",
            "xn--poema-9qae5a.com.br",
            .match
        ),
        (
            "*.xn--poema-9qae5a.com.br",
            "www.xn--poema-9qae5a.com.br",
            .noMatch
        ),
        (
            "*.xn--poema-9qae5a.com.br",
            "xn--poema-9qae5a.com.br",
            .match
        ),
        ("xn--poema-*.com.br", "xn--poema-9qae5a.com.br", .cannotProcess),
        ("xn--*-9qae5a.com.br", "xn--poema-9qae5a.com.br", .cannotProcess),
        ("*--poema-9qae5a.com.br", "xn--poema-9qae5a.com.br", .cannotProcess),
        // The following are adapted from the examples quoted from
        //   http://tools.ietf.org/html/rfc6125#section-6.4.3
        // (e.g., *.example.com would match foo.example.com but
        // not bar.foo.example.com or example.com).
        ("*.example.com", "foo.example.com", .noMatch),
        ("*.example.com", "bar.foo.example.com", .noMatch),
        ("*.example.com", "example.com", .match),
        ("baz*.example.net", "baz1.example.net", .cannotProcess),
        ("*baz.example.net", "foobaz.example.net", .cannotProcess),
        ("b*z.example.net", "buzz.example.net", .cannotProcess),
        // Wildcards should not be valid for public registry controlled domains,
        // and unknown/unrecognized domains, at least three domain components must
        // be present. For mozilla::pkix and NSS, there must always be at least two
        // labels after the wildcard label.
        ("*.test.example", ".test.example", .match),
        ("*.example.co.uk", ".example.co.uk", .match),
        ("*.example", ".example", .cannotProcess),
        // The result is different than Chromium, because Chromium takes into account
        // the additional knowledge it has that "co.uk" is a TLD. mozilla::pkix does
        // not know that.
        ("*.co.uk", ".co.uk", .match),
        ("*.com", ".com", .cannotProcess),
        ("*.us", ".us", .cannotProcess),
        ("*", "foo", .cannotProcess),
        // IDN variants of wildcards and registry controlled domains.
        (
            "*.xn--poema-9qae5a.com.br",
            ".xn--poema-9qae5a.com.br",
            .match
        ),
        (
            "*.example.xn--mgbaam7a8h",
            ".example.xn--mgbaam7a8h",
            .match
        ),
        ("*.xn--mgbaam7a8h", ".xn--mgbaam7a8h", .cannotProcess),
        // Wildcards should be permissible for 'private' registry-controlled
        // domains. (In mozilla::pkix, we do not know if it is a private registry-
        // controlled domain or not.)
        ("*.appspot.com", ".appspot.com", .match),
        ("*.s3.amazonaws.com", ".s3.amazonaws.com", .match),
        // Multiple wildcards are not valid.
        ("*.*.com", ".com", .cannotProcess),
        ("*.bar.*.com", ".com", .cannotProcess),
        // Absolute vs relative DNS name tests. Although not explicitly specified
        // in RFC 6125, absolute reference names (those ending in a .) should
        // match either absolute or relative presented names.
        // TODO: File errata against RFC 6125 about this.
        ("foo.com.", "foo.com", .noMatch),
        ("foo.com", "foo.com.", .match),
        ("foo.com.", "foo.com.", .noMatch),
        ("f.", "f", .noMatch),
        ("f", "f.", .match),
        ("f.", "f.", .noMatch),
        ("*.bar.foo.com.", ".bar.foo.com", .noMatch),
        ("*.bar.foo.com", ".bar.foo.com.", .match),
        ("*.bar.foo.com.", ".bar.foo.com.", .noMatch),
        ("*.com.", "example.com", .cannotProcess),
        ("*.com", "example.com.", .cannotProcess),
        ("*.com.", "example.com.", .cannotProcess),
        ("*.", "foo.", .cannotProcess),
        ("*.", "foo", .cannotProcess),
        // The result is different than Chromium because we don't know that co.uk is
        // a TLD.
        ("*.co.uk.", "foo.co.uk", .noMatch),
        ("*.co.uk.", "foo.co.uk.", .noMatch),

        // Empty constraint matches everything
        ("example.com", "", .match),
        ("*.foo.example.com", "", .match),

        // Longer constraint doesn't match.
        ("example.com", "foo.example.com", .noMatch),

        // Long domains
        //
        // Formula here: (string length * count) + (count - 1) + 7 (".com.au") == total number of bytes.
        //
        // We want to hit 254 bytes, so when "example" is the string (7 bytes) we end up at 31 repetitions, for:
        // (7 * 31) + 30 + 7 == 254.
        (Array(repeating: "example", count: 31).joined(separator: ".") + ".com.au", ".example.com.au", .cannotProcess),
        ("example.com.au", Array(repeating: "example", count: 31).joined(separator: ".") + ".com.au", .cannotProcess),

        // No hyphens beginning or ending labels
        ("-.example.com", "example.com", .cannotProcess),
        ("foo.-bar.example.com", "example.com", .cannotProcess),
        ("foo-.example.com", "example.com", .cannotProcess),
        ("foo-bar.example.com", "example.com", .match),
        ("foo.-example.com", "-example.com", .cannotProcess),
        ("foo.-bar.example.com", "foo.-bar.example.com", .cannotProcess),
        ("foo.bar-.example.com", "foo.bar-.example.com", .cannotProcess),
        ("foo-bar.example.com", "foo-bar.example.com", .match),

        // Long labels
        ("\(String(repeating: "a", count: 63)).example.com", "example.com", .match),
        ("\(String(repeating: "a", count: 64)).example.com", "example.com", .cannotProcess),
        (
            "\(String(repeating: "a", count: 63)).example.com", "\(String(repeating: "a", count: 63)).example.com",
            .match
        ),
        (
            "\(String(repeating: "a", count: 64)).example.com", "\(String(repeating: "a", count: 64)).example.com",
            .cannotProcess
        ),

        // All numeric labels
        ("1234567.example.com", "example.com", .match),
        ("foo.1234567.example.com", "foo.1234567.example.com", .match),
        ("foo.example.123", "foo.example.123", .cannotProcess),

        // Trailing period doesn't always match
        ("foo.com", "example.bar.", .noMatch),
        ("foo.com", "foo.www.", .noMatch),
    ]

    func testNameMatchesReference() throws {
        for (dnsName, constraint, expectation) in DNSNamesTests.fixtures {
            let actual = NameConstraintsPolicy.dnsNameMatchesConstraint(
                dnsName: dnsName.utf8,
                constraint: constraint.utf8
            )
            switch (actual, expectation) {
            case (.match, .match), (.noMatch, .noMatch), (.cannotProcess, .cannotProcess):
                ()
            default:
                XCTFail("Expected '\(dnsName)' matching '\(constraint)' to be \(expectation), got \(actual)")
            }
        }
    }

    func testReverseDNSLabels() throws {
        func reverse(_ string: String) -> [Substring] {
            return Array(ReverseDNSLabelSequence(string.utf8[...])).map { Substring($0) }
        }

        XCTAssertEqual(reverse("f."), ["", "f"])
        XCTAssertEqual(reverse("www-3.example.com"), ["com", "example", "www-3"])
        XCTAssertEqual(reverse("f....y."), ["", "y", "", "", "", "f"])
        XCTAssertEqual(reverse(".example.com"), ["com", "example", ""])
    }

    static func urisThatMatch(_ dnsName: String) -> [String] {
        return [
            "http://\(dnsName)/",
            "https://\(dnsName)",
            "http://user:password@\(dnsName)",
            "http://\(dnsName)/index.html",
            "https://\(dnsName)/foo/bar/baz?x=y",
            "ftp://user:password@\(dnsName):4343/cat.txt",
        ]
    }

    /// URIs that parse with a host but the host does NOT match the constraint.
    /// Depending on the dnsName these might also create invalid input.
    static func urisThatDontMatch(_ dnsName: String) -> [String] {
        return [
            // User and password parts don't match.
            "http://\(dnsName):\(dnsName)@sir.not.appearing.in.this.movie",

            // Scheme doesn't match
            "\(dnsName)://sir.not.appearing.in.this.movie/",

            // Path doesn't match
            "http://sir.not.appearing.in.this.movie/\(dnsName)/baz",
        ]
    }

    /// Will be rejected because they are invalid input.
    static func urisThatCannotBeProcessed(_ dnsName: String) -> [String] {
        return [
            // IP addresses cannot appear in constraint.
            "http://127.0.0.1",
            "http://[fe80::1]",

            // Host is required.
            "/foo/bar",
            "\(dnsName)",
        ]
    }

    func testURINamesMatchReferenceHostname() throws {
        // This adapts the basic checks from the DNS name case, as they apply to the host part of the constraint. However,
        // to each case we add a little URI special sauce to confirm that they all still work (or don't!).
        for (dnsName, constraint, expectation) in DNSNamesTests.fixtures {
            for uri in DNSNamesTests.urisThatMatch(dnsName) {
                let actual = NameConstraintsPolicy.uriNameMatchesConstraint(uriName: uri, constraint: constraint)
                switch (actual, expectation) {
                case (.match, .match), (.noMatch, .noMatch), (.cannotProcess, .cannotProcess):
                    ()
                default:
                    XCTFail("Expected '\(uri)' matching '\(constraint)' to be \(expectation), got \(actual)")
                }

                // Never works inverted: the constraint is not a URI with a host, and the URI is not a valid
                // DNS name constraint, so this can never be processed.
                let inverted = NameConstraintsPolicy.uriNameMatchesConstraint(uriName: constraint, constraint: uri)
                switch inverted {
                case .cannotProcess:
                    ()
                case .match, .noMatch:
                    XCTFail("Expected inverted '\(constraint)' matching '\(uri)' to be cannotProcess, got \(inverted)")
                }
            }

            if constraint == "" {
                // We don't test the "don't match" case on the empty constraint, because everything matches the empty constraint
                continue
            }

            for uri in DNSNamesTests.urisThatDontMatch(dnsName) {
                let actual = NameConstraintsPolicy.uriNameMatchesConstraint(uriName: uri, constraint: constraint)
                switch actual {
                case .noMatch, .cannotProcess:
                    ()
                case .match:
                    XCTFail("\(uri) incorrectly matched \(constraint)")
                }
            }

            for uri in DNSNamesTests.urisThatCannotBeProcessed(dnsName) {
                let actual = NameConstraintsPolicy.uriNameMatchesConstraint(uriName: uri, constraint: constraint)
                switch actual {
                case .cannotProcess:
                    ()
                case .match, .noMatch:
                    XCTFail("\(uri) incorrectly processed \(constraint)")
                }
            }
        }
    }
}
