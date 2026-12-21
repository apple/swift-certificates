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
#if canImport(Android)
import Android
#endif

enum NameConstraintValidationResultExpectation: Sendable {
    case match
    case noMatch
    case cannotProcess
}

final class IPAddressNameTests: XCTestCase {
    static let fixtures: [(ASN1OctetString, ASN1OctetString, NameConstraintValidationResultExpectation)] = [
        // Confirm a few CIDR masks
        (.v4("17.250.78.1"), .v4(subnet: "17.0.0.0", mask: "255.0.0.0"), .match),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.0.66", mask: "255.255.0.0"), .match),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.0", mask: "255.255.255.0"), .match),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "255.255.255.255"), .match),
        (.v4("18.250.78.1"), .v4(subnet: "17.0.0.0", mask: "255.0.0.0"), .noMatch),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.2", mask: "255.255.255.255"), .noMatch),

        // CIDR mask with zero bytes in weird places.
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "0.0.0.255"), .cannotProcess),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "0.0.255.255"), .cannotProcess),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "0.255.255.255"), .cannotProcess),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "255.0.255.0"), .cannotProcess),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "255.255.0.255"), .cannotProcess),

        // CIDR masks that aren't all zeros
        (.v4("17.250.78.1"), .v4(subnet: "17.0.0.0", mask: "128.0.0.0"), .match),
        (.v4("17.255.78.1"), .v4(subnet: "17.254.0.0", mask: "255.254.0.0"), .match),
        (.v4("17.255.78.1"), .v4(subnet: "17.254.0.0", mask: "255.255.0.0"), .noMatch),

        // CIDR masks with weird bit patterns
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "255.255.62.0"), .cannotProcess),
        (.v4("17.250.78.1"), .v4(subnet: "17.250.78.1", mask: "255.239.255.255"), .cannotProcess),

        // The all-zero mask is the /0 prefix and covers the whole address space.
        (.v4("17.250.78.1"), .v4(subnet: "0.0.0.0", mask: "0.0.0.0"), .match),

        // v4 address with v6 mask and vice-versa
        (.v4("17.250.78.1"), .v6(subnet: "8000::", mask: "8000::"), .noMatch),
        (.v6("fe80::"), .v4(subnet: "254.128.0.0", mask: "255.128.0.0"), .noMatch),

        // Confirm a few CIDR masks
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::", mask: "ffff:ffff:ffff:ffff::"), .match),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:0:0:0", mask: "ffff:ffff:ffff:ffff:ffff::"), .match),
        (
            .v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:0:0", mask: "ffff:ffff:ffff:ffff:ffff:ffff::"),
            .match
        ),
        (
            .v6("fe80::8d:f7d:79c5:5719"),
            .v6(subnet: "fe80::8d:f7d:79c5:0", mask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:0"), .match
        ),
        (
            .v6("fe80::8d:f7d:79c5:5719"),
            .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), .match
        ),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe81::", mask: "ffff:ffff:ffff:ffff::"), .noMatch),
        (
            .v6("fe80::8d:f7d:79d5:5719"),
            .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), .noMatch
        ),

        // CIDR mask with zero bytes in weird places.
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "::ffff"), .cannotProcess),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "::ffff:ffff"), .cannotProcess),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "ffff::ffff"), .cannotProcess),
        (
            .v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "ffff:0:0:ffff::ffff"),
            .cannotProcess
        ),

        // CIDR masks that aren't all zeros
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "8000::"), .match),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe80::8d:f7d:79c5:5719", mask: "fffe::"), .match),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe81::8d:f7d:79c5:5719", mask: "ffff:ffff::"), .noMatch),

        // CIDR masks with weird bit patterns
        (
            .v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "fe81::8d:f7d:79c5:5719", mask: "ffff:ffff:c9c9::"),
            .cannotProcess
        ),
        (
            .v6("fe80::8d:f7d:79c5:5719"),
            .v6(subnet: "fe81::8d:f7d:79c5:5719", mask: "ffff:ffff:feff:ffff:ffff:ffff:ffff:ffff"), .cannotProcess
        ),

        // The all-zero mask is the /0 prefix and covers the whole address space.
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "::", mask: "::"), .match),

        // Require exactly double the bytes for the subnet.
        (.v4("17.250.78.1"), ASN1OctetString(contentBytes: .init(repeating: 0xff, count: 1)), .cannotProcess),
        (.v4("17.250.78.1"), ASN1OctetString(contentBytes: .init(repeating: 0xff, count: 7)), .cannotProcess),
        (.v4("17.250.78.1"), ASN1OctetString(contentBytes: .init(repeating: 0xff, count: 9)), .cannotProcess),
        (
            .v6("fe80::8d:f7d:79c5:5719"), ASN1OctetString(contentBytes: .init(repeating: 0xff, count: 1)),
            .cannotProcess
        ),
        (
            .v6("fe80::8d:f7d:79c5:5719"), ASN1OctetString(contentBytes: .init(repeating: 0xff, count: 31)),
            .cannotProcess
        ),
        (
            .v6("fe80::8d:f7d:79c5:5719"), ASN1OctetString(contentBytes: .init(repeating: 0xff, count: 33)),
            .cannotProcess
        ),
    ]

    static let allZeroMaskFixtures: [(ASN1OctetString, ASN1OctetString)] = [
        (.v4("17.250.78.1"), .v4(subnet: "0.0.0.0", mask: "0.0.0.0")),
        (.v6("fe80::8d:f7d:79c5:5719"), .v6(subnet: "::", mask: "::")),
    ]

    func testAllZeroMaskIsValidCIDRMask() {
        XCTAssertTrue([UInt8](repeating: 0, count: 4)[...].isValidCIDRMask)
        XCTAssertTrue([UInt8](repeating: 0, count: 16)[...].isValidCIDRMask)
    }

    func testConstraints() throws {
        // (presented name, constraint, expected validation result)
        for (presentedName, constraint, expectation) in IPAddressNameTests.fixtures {
            let actual = NameConstraintsPolicy.ipAddressMatchesConstraint(
                ipAddress: presentedName,
                constraint: constraint
            )
            switch (actual, expectation) {
            case (.match, .match), (.noMatch, .noMatch), (.cannotProcess, .cannotProcess):
                ()
            default:
                XCTFail(
                    "Expected \(expectation), got \(actual) for address \(presentedName) constraint \(constraint)"
                )
            }
        }
    }
}

extension ASN1OctetString {
    static func v4(_ ipv4Address: String) -> ASN1OctetString {
        var addr = in_addr()
        let rc = inet_pton(AF_INET, ipv4Address, &addr)
        precondition(rc == 1)

        let bytes = Swift.withUnsafeBytes(of: &addr) {
            ArraySlice($0)
        }

        return .init(contentBytes: bytes)
    }

    static func v6(_ ipv6Address: String) -> ASN1OctetString {
        var addr = in6_addr()
        let rc = inet_pton(AF_INET6, ipv6Address, &addr)
        precondition(rc == 1)

        let bytes = Swift.withUnsafeBytes(of: &addr) {
            ArraySlice($0)
        }

        return .init(contentBytes: bytes)
    }

    static func v4(subnet: String, mask: String) -> ASN1OctetString {
        let subnet = ASN1OctetString.v4(subnet)
        let mask = ASN1OctetString.v4(mask)
        return ASN1OctetString(contentBytes: subnet.bytes + mask.bytes)
    }

    static func v6(subnet: String, mask: String) -> ASN1OctetString {
        let subnet = ASN1OctetString.v6(subnet)
        let mask = ASN1OctetString.v6(mask)
        return ASN1OctetString(contentBytes: subnet.bytes + mask.bytes)
    }
}
