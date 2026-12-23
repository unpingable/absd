extern crate std;
use super::*;
use std::vec;
use std::vec::Vec;

// First-party encodings from the ACPI grammar; no captured firmware bytes.

fn table(signature: &[u8; 4], aml: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADER_BYTES];
    bytes[..4].copy_from_slice(signature);
    let length = (HEADER_BYTES + aml.len()) as u32;
    bytes[4..8].copy_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(aml);
    bytes
}

fn dsdt_of(aml: &[u8]) -> Vec<u8> {
    table(b"DSDT", aml)
}

/// `payload` behind a PkgLength of `width` bytes (the length counts itself).
fn pkg(width: usize, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() + width;
    let mut out = if width == 1 {
        assert!(length < 64);
        vec![length as u8]
    } else {
        assert!(length < 1 << (4 + 8 * (width - 1)));
        let mut out = vec![(((width - 1) as u8) << 6) | (length & 0xf) as u8];
        for byte in 0..width - 1 {
            out.push((length >> (4 + 8 * byte)) as u8);
        }
        out
    };
    out.extend_from_slice(payload);
    out
}

fn block(opcode: &[u8], name: &[u8], body: &[u8]) -> Vec<u8> {
    let mut payload = name.to_vec();
    payload.extend_from_slice(body);
    let mut out = opcode.to_vec();
    out.extend_from_slice(&pkg(if payload.len() < 62 { 1 } else { 2 }, &payload));
    out
}

/// Name (<name>, Package (<count>) { <elements> }).
fn name_package(name: &[u8], count: u8, elements: &[u8], width: usize) -> Vec<u8> {
    let mut payload = vec![count];
    payload.extend_from_slice(elements);
    let mut out = vec![0x08];
    out.extend_from_slice(name);
    out.push(0x12);
    out.extend_from_slice(&pkg(width, &payload));
    out
}

/// Name (_S5_, Package (4) { a, b, Zero, Zero }) with byte constants.
fn s5(a: u8, b: u8) -> Vec<u8> {
    name_package(b"_S5_", 4, &[0x0a, a, 0x0a, b, 0, 0], 1)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// The tolerant search alone, without the strict walk in front.
fn tolerant(tables: &[&[u8]]) -> Result<Found, Refusal> {
    let mut search = Search::new();
    for table in tables {
        search.scan(table);
    }
    search.finish()
}

/// The whole decision as the kernel makes it: DSDT, then SSDTs.
fn decide(dsdt: &[u8], ssdts: &[&[u8]]) -> Result<Found, Refusal> {
    let mut decision = Decision::new(dsdt);
    for ssdt in ssdts {
        decision.ssdt(ssdt);
    }
    decision.finish()
}

fn strict(aml: &[u8]) -> Result<(u8, u8), S5Error> {
    acpi::s5_sleep_types(&dsdt_of(aml))
}

const UNKNOWN: &[u8] = &[0x70, 0x01, b'F', b'L', b'A', b'G']; // Store (One, FLAG)

fn found(types: (u8, u8), form: Form, table: usize) -> Result<Found, Refusal> {
    Ok(Found { types, form, table })
}

#[test]
fn accepted_before_stays_strict_with_the_same_values() {
    // At the root, under the root prefix, inside Scope (\), nested root
    // scopes, and the QEMU layout the strict walk was written for.
    let mut sleeps = b"\x08_S3_\x12\x06\x04\x01\x01\x00\x00".to_vec();
    sleeps.extend_from_slice(b"\x08_S4_\x12\x08\x04\x0a\x02\x0a\x02\x00\x00");
    sleeps.extend_from_slice(b"\x08_S5_\x12\x06\x04\x00\x00\x00\x00");
    let mut qemu = block(&[0x10], b"\\\0", b"\x5b\x80DBG_\x01\x0b\x02\x04\x01");
    qemu.extend_from_slice(b"\x08PICF\x00\x14\x0c_PIC\x01\x70\x68PICF");
    qemu.extend_from_slice(&block(&[0x10], b"\\\0", &sleeps));
    for (aml, types) in [
        (s5(5, 5), (5, 5)),
        (name_package(b"\\_S5_", 4, &[0x0a, 7, 0, 0, 0], 1), (7, 0)),
        (block(&[0x10], b"\\\0", &s5(6, 1)), (6, 1)),
        (
            block(&[0x10], b"\\\0", &block(&[0x10], b"\\\0", &s5(5, 0))),
            (5, 0),
        ),
        (qemu, (0, 0)),
    ] {
        assert_eq!(strict(&aml), Ok(types));
        assert_eq!(decide(&dsdt_of(&aml), &[]), found(types, Form::Strict, 0));
        // The tolerant walk reaches the same term with the same values.
        assert_eq!(tolerant(&[&dsdt_of(&aml)]), found(types, Form::RootTerm, 0));
    }
}

#[test]
fn duplicate_definitions_must_agree() {
    let twice = cat(&[&s5(5, 5), &block(&[0x10], b"\\\0", &s5(5, 5))]);
    assert_eq!(strict(&twice), Err(S5Error::Ambiguous));
    assert_eq!(
        decide(&dsdt_of(&twice), &[]),
        found((5, 5), Form::RootTerm, 0)
    );
    for other in [s5(5, 0), s5(0, 5), s5(7, 7)] {
        let differ = cat(&[&s5(5, 5), &other]);
        assert_eq!(decide(&dsdt_of(&differ), &[]), Err(Refusal::Disagree));
        let differ = cat(&[&other, &s5(5, 5)]);
        assert_eq!(decide(&dsdt_of(&differ), &[]), Err(Refusal::Disagree));
    }
}

#[test]
fn name_bytes_in_strings_and_method_bodies_are_not_definitions() {
    // Name (STR0, "x_S5_y"); Method (MTH0) { Store (\_S5_, Local0) }
    let string = b"\x08STR0\x0dx_S5_y\0".to_vec();
    let method = block(&[0x14], b"MTH0", b"\x00\x70\\_S5_\x60");
    // A string whose bytes continue like a definition is still data.
    let shaped = cat(&[
        b"\x08STR1\x0d\x08_S5_\x12\x06\x04\x0a\x03\x0a\x03\x01\x01",
        &[0],
    ]);
    let noise = cat(&[&string, &method, &shaped]);
    assert_eq!(strict(&noise), Err(S5Error::Ambiguous));
    assert_eq!(decide(&dsdt_of(&noise), &[]), Err(Refusal::NotFound));
    // With a real definition the references no longer refuse it.
    let real = cat(&[&string, &method, &s5(5, 5)]);
    assert_eq!(strict(&real), Err(S5Error::Ambiguous));
    assert_eq!(
        decide(&dsdt_of(&real), &[]),
        found((5, 5), Form::RootTerm, 0)
    );
    // Shaped bytes in data are held to the same agreement rule.
    let real = cat(&[&shaped, &s5(5, 5)]);
    assert_eq!(decide(&dsdt_of(&real), &[]), Err(Refusal::Disagree));
}

#[test]
fn definitions_that_would_need_evaluation_refuse_by_name() {
    let inner = s5(5, 5);
    let rooted = name_package(b"\\_S5_", 4, &[0x0a, 5, 0x0a, 5, 0, 0], 1);
    let method = |body: &[u8]| block(&[0x14], b"MTH0", &cat(&[&[0], body]));
    let conditional = |op: u8, body: &[u8]| block(&[op], b"", &cat(&[&[0x01], body]));
    for (aml, refusal) in [
        (method(&inner), Refusal::Method),
        (method(&rooted), Refusal::Method),
        // \_S5 itself a Method: built at run time.
        (block(&[0x14], b"_S5_", b"\x00\xa4\x00"), Refusal::Method),
        (conditional(0xa0, &inner), Refusal::Conditional),
        (conditional(0xa2, &rooted), Refusal::Conditional),
        (block(&[0xa1], b"", &inner), Refusal::Conditional),
        (block(&[0x10], b"\\_SB_", &inner), Refusal::Nested),
        (block(&[0x10], b"\\_SB_", &rooted), Refusal::Nested),
        (block(&[0x5b, 0x82], b"DEV0", &inner), Refusal::Nested),
        // A root scope hidden inside a non-root one is not walked.
        (
            block(&[0x10], b"\\_SB_", &block(&[0x10], b"\\\0", &inner)),
            Refusal::Nested,
        ),
    ] {
        assert!(strict(&aml).is_err());
        assert_eq!(decide(&dsdt_of(&aml), &[]), Err(refusal), "{aml:x?}");
        // An established root definition that agrees is accepted; one that
        // differs refuses rather than choosing. When `\_S5` is itself a
        // Method, no Name is taken (Codex review 2026-12-03).
        let with = cat(&[&aml, &s5(5, 5)]);
        if refusal != Refusal::Method || aml[2..6] != *b"_S5_" {
            assert_eq!(
                decide(&dsdt_of(&with), &[]),
                found((5, 5), Form::RootTerm, 0),
                "{aml:x?}"
            );
            let with = cat(&[&aml, &s5(5, 4)]);
            assert_eq!(decide(&dsdt_of(&with), &[]), Err(Refusal::Disagree));
        } else {
            for with in [cat(&[&aml, &s5(5, 5)]), cat(&[&s5(5, 5), &aml])] {
                assert_eq!(decide(&dsdt_of(&with), &[]), Err(Refusal::Method));
            }
        }
    }
}

#[test]
fn a_method_named_s5_anywhere_refuses_every_name() {
    // Codex review 2026-12-03: `Method (\_S5)` beside a root
    // `Name (\_S5, Package)` returned the Name's values. Owner rule:
    // preserve the refusal of `_S5` candidates that are not established.
    let method = |name: &[u8], width: usize| {
        let mut body = name.to_vec();
        body.extend_from_slice(b"\x00\xa4\x00");
        let mut out = vec![0x14];
        out.extend_from_slice(&pkg(width, &body));
        out
    };
    let rooted = name_package(b"\\_S5_", 4, &[0x0a, 5, 0x0a, 5, 0, 0], 1);
    let mut methods = Vec::new();
    for width in 1..=4 {
        methods.push(method(b"_S5_", width));
        methods.push(method(b"\\_S5_", width));
    }
    // Where the walk does not parse: a non-root scope (and `^` back to the
    // root from it), a Device, a conditional, a Method body, after a stop.
    methods.push(block(&[0x10], b"\\_SB_", &method(b"_S5_", 1)));
    methods.push(block(&[0x10], b"\\_SB_", &method(b"^_S5_", 1)));
    methods.push(block(&[0x5b, 0x82], b"DEV0", &method(b"_S5_", 1)));
    methods.push(block(&[0xa0], b"", &cat(&[&[0x01], &method(b"\\_S5_", 2)])));
    methods.push(block(&[0x14], b"MTH0", &cat(&[&[0], &method(b"_S5_", 1)])));
    let late = cat(&[UNKNOWN, &method(b"_S5_", 1)]);
    for method in &methods {
        for name in [&s5(5, 5), &rooted] {
            for aml in [cat(&[method, name]), cat(&[name, method])] {
                assert!(strict(&aml).is_err(), "{aml:x?}");
                assert_eq!(
                    decide(&dsdt_of(&aml), &[]),
                    Err(Refusal::Method),
                    "{aml:x?}"
                );
            }
            // The Method in one SSDT, the Name in another.
            let dsdt = dsdt_of(b"\x08NUM0\x00");
            let (a, b) = (table(b"SSDT", method), table(b"SSDT", name));
            assert_eq!(decide(&dsdt, &[&a, &b]), Err(Refusal::Method));
            assert_eq!(decide(&dsdt, &[&b, &a]), Err(Refusal::Method));
        }
    }
    // After an unwalked stop, behind an established Name.
    let aml = cat(&[&s5(5, 5), &late]);
    assert_eq!(decide(&dsdt_of(&aml), &[]), Err(Refusal::Method));
    // Method bytes inside data are data: a Buffer, another Name's string.
    for data in [
        block(&[0x11], b"", &cat(&[b"\x0a\x10", &method(b"_S5_", 1)])),
        cat(&[b"\x08STR0\x0d", &method(b"_S5_", 1)[..6], &[0]]),
    ] {
        let aml = cat(&[&data, &s5(5, 5)]);
        assert_eq!(
            decide(&dsdt_of(&aml), &[]),
            found((5, 5), Form::RootTerm, 0),
            "{aml:x?}"
        );
    }
}

#[test]
fn a_package_must_end_where_its_length_ends() {
    // Codex review 2026-12-03: two good integers and then a dangling
    // BytePrefix inside the PkgLength supplied sleep types from an SSDT.
    let dsdt = dsdt_of(b"\x08NUM0\x00");
    for (elements, count, refusal) in [
        (&[0x0a, 5, 0x0a, 5, 0x0a][..], 2u8, Refusal::PackageLength),
        (&[0x0a, 5, 0x0a, 5, 0x0a], 4, Refusal::PackageLength),
        (&[0x0a, 5, 0x0a, 5, 0x0b, 0], 4, Refusal::PackageLength),
        (
            &[0x0a, 5, 0x0a, 5, 0x0c, 0, 0, 0],
            4,
            Refusal::PackageLength,
        ),
        (&[0x0a, 5, 0x0a, 5, 0x70], 4, Refusal::ElementEncoding),
        (&[0x0a, 5, 0x0a, 5, 0x00, 0xff], 4, Refusal::ElementEncoding),
        (&[0x0a, 5, 0x0a, 5, 0x00], 2, Refusal::Elements),
        (&[0, 0, 0, 0, 0], 4, Refusal::Elements),
    ] {
        let definition = name_package(b"_S5_", count, elements, 1);
        // From an SSDT, alone or in a root scope.
        for ssdt in [
            table(b"SSDT", &definition),
            table(b"SSDT", &block(&[0x10], b"\\\0", &definition)),
        ] {
            assert_eq!(decide(&dsdt, &[&ssdt]), Err(refusal), "{elements:x?}");
        }
        // From the DSDT: the strict walk and the tolerant walk alike.
        assert!(strict(&definition).is_err(), "{elements:x?}");
        assert_eq!(
            decide(&dsdt_of(&definition), &[]),
            Err(refusal),
            "{elements:x?}"
        );
        let twice = cat(&[&definition, &definition]);
        assert_eq!(decide(&dsdt_of(&twice), &[]), Err(refusal), "{elements:x?}");
        // The shaped-occurrence reader agrees.
        assert!(complete_package(&definition, 6).is_err());
    }
    // Fewer initializers than declared is a whole package.
    let short = name_package(b"_S5_", 4, &[0x0a, 5, 0x0a, 5], 1);
    assert_eq!(strict(&short), Ok((5, 5)));
    let ssdt = table(b"SSDT", &short);
    assert_eq!(decide(&dsdt, &[&ssdt]), found((5, 5), Form::RootTerm, 1));
}

#[test]
fn root_definition_forms_that_refuse() {
    for (aml, refusal) in [
        (b"\x08_S5_\x0a\x05".to_vec(), Refusal::NotNamePackage),
        (b"\x08_S5_PNVB".to_vec(), Refusal::NotNamePackage),
        (b"\x06SLP5_S5_".to_vec(), Refusal::Alias),
        (b"\x06SLP5\\_S5_".to_vec(), Refusal::Alias),
        (name_package(b"^_S5_", 2, &[0, 0], 1), Refusal::ParentPath),
        (name_package(b"_S5_", 1, &[0x0a, 5], 1), Refusal::Elements),
        (
            name_package(b"_S5_", 2, &[0x70, 0, 0], 1),
            Refusal::ElementEncoding,
        ),
        (
            name_package(b"_S5_", 2, &[0xff, 0], 1),
            Refusal::ElementEncoding,
        ),
        (
            name_package(b"_S5_", 2, &[b'S', b'L', b'P', b'A', 0], 1),
            Refusal::ElementEncoding,
        ),
        (name_package(b"_S5_", 2, &[0x0a, 8, 0], 1), Refusal::Value),
        (
            name_package(b"_S5_", 2, &[0x0b, 0, 1, 0], 1),
            Refusal::Value,
        ),
    ] {
        // A second, good definition must not rescue a bad root one.
        for aml in [
            aml.clone(),
            cat(&[&aml, &s5(5, 5)]),
            cat(&[&s5(5, 5), &aml]),
        ] {
            assert_eq!(decide(&dsdt_of(&aml), &[]), Err(refusal), "{aml:x?}");
        }
    }
    // Another object's path ending in _S5_ is not \_S5.
    let other = name_package(b"\x2e_SB__S5_", 2, &[0, 0], 1);
    assert_eq!(decide(&dsdt_of(&other), &[]), Err(Refusal::NotFound));
}

#[test]
fn element_encodings() {
    for (elements, types) in [
        (&[0x00, 0x00][..], (0, 0)),
        (&[0x01, 0x00], (1, 0)),
        (&[0x00, 0x01], (0, 1)),
        (&[0x0a, 0x07, 0x0a, 0x06], (7, 6)),
        (&[0x0b, 0x05, 0x00, 0x01], (5, 1)),
        (&[0x0c, 0x04, 0, 0, 0, 0x0a, 0x03], (4, 3)),
        (&[0x0e, 0x02, 0, 0, 0, 0, 0, 0, 0, 0x00], (2, 0)),
    ] {
        for count in [2u8, 3, 4] {
            let mut all = elements.to_vec();
            all.extend(core::iter::repeat_n(0, usize::from(count) - 2));
            let definition = name_package(b"_S5_", count, &all, 1);
            // As an established root term (a duplicate defeats the strict walk).
            let twice = cat(&[&definition, &definition]);
            assert_eq!(
                decide(&dsdt_of(&twice), &[]),
                found(types, Form::RootTerm, 0)
            );
            // As a shaped occurrence: the complete-package reader agrees.
            assert_eq!(complete_package(&definition, 6), Ok(types));
        }
    }
}

#[test]
fn package_length_forms_and_truncation() {
    let elements = [0x0a, 5, 0x0a, 4, 0, 0];
    for width in 1..=4 {
        let definition = name_package(b"_S5_", 4, &elements, width);
        let twice = cat(&[&definition, &definition]);
        assert_eq!(
            decide(&dsdt_of(&twice), &[]),
            found((5, 4), Form::RootTerm, 0),
            "width {width}"
        );
        assert_eq!(complete_package(&definition, 6), Ok((5, 4)));
        // Every truncation of the table refuses; none reads past the end.
        for cut in 1..definition.len() {
            let short = &definition[..cut];
            assert!(decide(&dsdt_of(short), &[]).is_err(), "{width} {cut}");
            if cut > 6 {
                assert!(complete_package(short, 6).is_err());
            }
        }
        // A PkgLength that runs past the table, or past its TermList.
        let mut long = definition.clone();
        long[6] += 1;
        assert_eq!(
            decide(&dsdt_of(&long), &[]),
            Err(Refusal::PackageLength),
            "width {width}"
        );
        let scoped = cat(&[&block(&[0x10], b"\\\0", &long), &[0, 0, 0, 0]]);
        assert_eq!(decide(&dsdt_of(&scoped), &[]), Err(Refusal::PackageLength));
    }
    // Reserved bits in a multi-byte lead, and a zero length.
    for lead in [0x50u8, 0x00] {
        let mut bad = name_package(b"_S5_", 4, &elements, 2);
        bad[6] = lead;
        assert_eq!(decide(&dsdt_of(&bad), &[]), Err(Refusal::PackageLength));
    }
    // Shaped occurrences must fill their package exactly and hold 2..=4.
    assert_eq!(
        complete_package(&name_package(b"_S5_", 5, &[0, 0, 0, 0, 0], 1), 6),
        Err(Refusal::Elements)
    );
    assert_eq!(
        complete_package(&name_package(b"_S5_", 2, &[0, 0, 0], 1), 6),
        Err(Refusal::Elements)
    );
    assert_eq!(
        complete_package(&name_package(b"_S5_", 2, &[0], 1), 6),
        Err(Refusal::Elements)
    );
    assert_eq!(
        complete_package(&name_package(b"_S5_", 2, &[0, 0x0a], 1), 6),
        Err(Refusal::PackageLength)
    );
}

#[test]
fn a_term_the_walk_cannot_bound_ends_only_its_term_list() {
    // After the definition: the strict walk refused the whole table.
    let after = cat(&[&s5(5, 5), UNKNOWN]);
    assert!(matches!(strict(&after), Err(S5Error::RootIdentity { .. })));
    assert_eq!(
        decide(&dsdt_of(&after), &[]),
        found((5, 5), Form::RootTerm, 0)
    );
    // Inside a root scope: the walk resumes after that scope.
    let scoped = cat(&[&block(&[0x10], b"\\\0", UNKNOWN), &s5(5, 5)]);
    assert!(strict(&scoped).is_err());
    assert_eq!(
        decide(&dsdt_of(&scoped), &[]),
        found((5, 5), Form::RootTerm, 0)
    );
    // Before the definition in the same list: its position is unknown, so
    // it is disclosed and refused, never taken (#206 F05).
    let before = cat(&[b"\x08NUM0\x00", UNKNOWN, &s5(5, 5)]);
    assert_eq!(
        decide(&dsdt_of(&before), &[]),
        Err(Refusal::Unestablished {
            opcode: 0x70,
            stop: HEADER_BYTES + 6,
            at: HEADER_BYTES + 6 + UNKNOWN.len(),
            types: (5, 5),
        })
    );
    // The same bytes may be a Method body the walk could not see.
    let hidden = cat(&[UNKNOWN, &block(&[0x14], b"MTH0", &cat(&[&[0], &s5(5, 5)]))]);
    assert!(matches!(
        decide(&dsdt_of(&hidden), &[]),
        Err(Refusal::Unestablished { opcode: 0x70, .. })
    ));
    // An established definition is not undone by an unwalked one that
    // agrees; one that differs refuses.
    let both = cat(&[&s5(5, 5), UNKNOWN, &s5(5, 5)]);
    assert_eq!(
        decide(&dsdt_of(&both), &[]),
        found((5, 5), Form::RootTerm, 0)
    );
    let both = cat(&[&s5(5, 5), UNKNOWN, &s5(5, 6)]);
    assert_eq!(decide(&dsdt_of(&both), &[]), Err(Refusal::Disagree));
    // Nothing shaped after the stop: not found, so the SSDTs are searched.
    let none = cat(&[UNKNOWN, b"\x08STR0\x0d_S5_\0"]);
    assert_eq!(decide(&dsdt_of(&none), &[]), Err(Refusal::NotFound));
    // Root scopes nested past the bound end that list, not the search.
    let mut deep = s5(5, 5);
    for _ in 0..=MAX_DEPTH {
        deep = block(&[0x10], b"\\\0", &deep);
    }
    assert!(matches!(
        decide(&dsdt_of(&deep), &[]),
        Err(Refusal::Unestablished { opcode: 0x10, .. })
    ));
}

#[test]
fn found_only_in_an_ssdt() {
    let dsdt = dsdt_of(&cat(&[b"\x08NUM0\x00", &block(&[0x14], b"MTH0", b"\x00")]));
    let empty = table(b"SSDT", b"\x08NUM1\x01");
    let holds = table(b"SSDT", &block(&[0x10], b"\\\0", &s5(7, 7)));
    assert_eq!(decide(&dsdt, &[]), Err(Refusal::NotFound));
    assert_eq!(decide(&dsdt, &[&empty]), Err(Refusal::NotFound));
    assert_eq!(
        decide(&dsdt, &[&empty, &holds]),
        found((7, 7), Form::RootTerm, 2)
    );
    assert_eq!(
        decide(&dsdt, &[&holds, &empty, &holds]),
        found((7, 7), Form::RootTerm, 1)
    );
    // Two SSDTs that differ refuse; the DSDT's own definition is final.
    let other = table(b"SSDT", &s5(5, 5));
    assert_eq!(decide(&dsdt, &[&holds, &other]), Err(Refusal::Disagree));
    assert_eq!(
        decide(&dsdt_of(&s5(5, 5)), &[&holds]),
        found((5, 5), Form::Strict, 0)
    );
    // A DSDT that refuses is not rescued by an SSDT.
    let conditional = dsdt_of(&block(&[0xa0], b"", &cat(&[&[1], &s5(5, 5)])));
    assert_eq!(decide(&conditional, &[&holds]), Err(Refusal::Conditional));
    // A table shorter than its header holds nothing.
    assert_eq!(
        decide(&dsdt, &[&[0u8; 10][..], &holds]).map(|f| f.table),
        Ok(2)
    );
}

/// Deterministic mutation: nothing panics or reads out of bounds, values
/// stay in range, and the strict walk's acceptances are never changed.
#[test]
fn mutated_tables_stay_bounded_and_never_change_a_strict_answer() {
    let rich = cat(&[
        b"\x08STR0\x0dhello\0",
        b"\x5b\x80REG0\x01\x0b\x00\x06\x0a\x02",
        &block(&[0x5b, 0x81], b"REG0", b"\x01FLD0\x08"),
        &block(&[0x14], b"MTH0", b"\x00\x70\x01\x60"),
        &block(
            &[0x10],
            b"\\_SB_",
            &block(&[0x5b, 0x82], b"DEV0", b"\x08_HID\x0c\x41\xd0\x0a\x03"),
        ),
        &block(&[0xa0], b"", b"\x01\x08_S3_\x12\x06\x04\x01\x01\x00\x00"),
        &block(
            &[0x10],
            b"\\\0",
            &name_package(b"_S5_", 4, &[0x0a, 5, 0x0a, 5, 0, 0], 1),
        ),
        b"\x08NUM1\x01",
    ]);
    assert_eq!(strict(&rich), Ok((5, 5)));
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut strict_accepts = 0;
    for round in 0..200_000 {
        let mut aml = rich.clone();
        for _ in 0..1 + round % 3 {
            let at = next() as usize % aml.len();
            match next() % 4 {
                0 => aml[at] = next() as u8,
                1 => {
                    aml[at] = [0x08, 0x10, 0x12, 0x14, 0x5b, 0x5c, 0xa0, 0x00][next() as usize % 8]
                }
                2 => aml.truncate(at.max(1)),
                _ => {
                    let from = next() as usize % rich.len();
                    let take = (next() as usize % 12).min(rich.len() - from);
                    aml.splice(at..at, rich[from..from + take].iter().copied());
                }
            }
        }
        let table = dsdt_of(&aml);
        let tolerant = tolerant(&[&table]);
        if let Ok(found) = tolerant {
            assert!(found.types.0 <= 7 && found.types.1 <= 7);
        }
        if let Ok(types) = acpi::s5_sleep_types(&table) {
            strict_accepts += 1;
            assert_eq!(tolerant.map(|f| f.types), Ok(types), "{aml:x?}");
            assert_eq!(decide(&table, &[]), found(types, Form::Strict, 0));
        }
    }
    assert!(strict_accepts > 1000, "{strict_accepts}");
}

#[test]
fn a_method_s5_in_an_ssdt_refuses_the_dsdt_name() {
    // Coordinator follow-up 2026-12-03 (HOLES H12): the DSDT's Name and an
    // SSDT's `Method (\_S5)` are the same conflict across tables.
    let method = |name: &[u8]| block(&[0x14], name, b"\x00\xa4\x00");
    let ssdts = [
        table(b"SSDT", &method(b"_S5_")),
        table(b"SSDT", &method(b"\\_S5_")),
        table(b"SSDT", &block(&[0x10], b"\\_SB_", &method(b"^_S5_"))),
        table(b"SSDT", &cat(&[UNKNOWN, &method(b"_S5_")])),
    ];
    let empty = table(b"SSDT", b"\x08NUM1\x01");
    // Strict (one `_S5_` in the DSDT) and tolerant (two that agree).
    for dsdt in [s5(5, 5), cat(&[&s5(5, 5), &s5(5, 5)])] {
        let dsdt = dsdt_of(&dsdt);
        assert!(decide(&dsdt, &[&empty]).is_ok());
        for ssdt in &ssdts {
            assert_eq!(decide(&dsdt, &[ssdt]), Err(Refusal::Method), "{ssdt:x?}");
            assert_eq!(decide(&dsdt, &[&empty, ssdt]), Err(Refusal::Method));
        }
    }
    // An SSDT Name beside the DSDT's still supplies nothing and changes
    // nothing: the DSDT decides, as before.
    let other = table(b"SSDT", &s5(7, 7));
    assert_eq!(
        decide(&dsdt_of(&s5(5, 5)), &[&other]),
        found((5, 5), Form::Strict, 0)
    );
    // A DSDT that refuses still refuses.
    let conditional = dsdt_of(&block(&[0xa0], b"", &cat(&[&[1], &s5(5, 5)])));
    let all: Vec<&[u8]> = ssdts.iter().map(|t| t.as_slice()).collect();
    assert_eq!(decide(&conditional, &all), Err(Refusal::Conditional));
}

/// Puts a Method somewhere in a table.
type Place<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

#[test]
fn every_name_string_form_of_s5_is_decoded() {
    // Codex review round 2 (2026-12-03): `Method (\x5c\x2f\x01_S5_)` (root
    // prefix and a one-segment MultiNamePrefix) inside Scope (\_SB_) was
    // not seen, so the root Name's values were taken. Each encoding below
    // names one segment `_S5_`, which may be `\_S5`; each must refuse.
    let s5_forms: [&[u8]; 9] = [
        b"_S5_",
        b"\\_S5_",
        b"^_S5_",
        b"^^_S5_",
        b"\x2f\x01_S5_",
        b"\\\x2f\x01_S5_",
        b"^\x2f\x01_S5_",
        b"^^^\x2f\x01_S5_",
        b"^^\x2f\x01_S5_",
    ];
    // Paths that cannot be `\_S5`: two or more segments, or NullName.
    let other_forms: [&[u8]; 6] = [
        b"\\\x2e_SB__S5_",
        b"\x2e_SB__S5_",
        b"^\x2e_SB__S5_",
        b"\\\x2f\x02_SB__S5_",
        b"\x2f\x03_SB_PCI0_S5_",
        b"\x00",
    ];
    let method = |name: &[u8]| block(&[0x14], name, b"\x00\xa4\x00");
    // Where the walk reads the Method's name, and where it does not.
    let places: [Place; 6] = [
        &|m| m.to_vec(),
        &|m| block(&[0x10], b"\\_SB_", m),
        &|m| block(&[0x5b, 0x82], b"DEV0", m),
        &|m| block(&[0xa0], b"", &cat(&[&[0x01], m])),
        &|m| block(&[0x14], b"MTH0", &cat(&[&[0], m])),
        &|m| cat(&[UNKNOWN, m]),
    ];
    for (place, put) in places.iter().enumerate() {
        for form in s5_forms {
            let aml = cat(&[&s5(5, 5), &put(&method(form))]);
            assert_eq!(
                decide(&dsdt_of(&aml), &[]),
                Err(Refusal::Method),
                "place {place} form {form:x?}"
            );
            // Across tables: the DSDT decides, the SSDT holds the Method.
            let ssdt = table(b"SSDT", &put(&method(form)));
            assert_eq!(
                decide(&dsdt_of(&s5(5, 5)), &[&ssdt]),
                Err(Refusal::Method),
                "ssdt place {place} form {form:x?}"
            );
        }
        if place == 5 {
            continue; // After a stop the established Name is still first.
        }
        for form in other_forms {
            let aml = cat(&[&s5(5, 5), &put(&method(form))]);
            assert!(
                decide(&dsdt_of(&aml), &[]).is_ok(),
                "place {place} form {form:x?}"
            );
        }
    }
    // A Name of `_S5_` spelled with a MultiNamePrefix where the walk does
    // not parse is a definition-shaped occurrence like any other spelling:
    // it must agree with the root Name, and alone it refuses by position.
    for form in [&b"\x2f\x01_S5_"[..], b"\\\x2f\x01_S5_"] {
        let name = |a, b| name_package(form, 4, &[0x0a, a, 0x0a, b, 0, 0], 1);
        let scoped = block(&[0x10], b"\\_SB_", &name(5, 4));
        let aml = cat(&[&s5(5, 5), &scoped]);
        assert_eq!(
            decide(&dsdt_of(&aml), &[]),
            Err(Refusal::Disagree),
            "{form:x?}"
        );
        let conditional = block(&[0xa0], b"", &cat(&[&[0x01], &name(5, 5)]));
        assert_eq!(
            decide(&dsdt_of(&conditional), &[]),
            Err(Refusal::Conditional)
        );
    }
}

#[test]
fn served_poweroff_requires_strict_provenance_unless_explicit() {
    let one = s5(5, 5);
    let strict = decide(&dsdt_of(&one), &[]).unwrap();
    let tolerant = decide(&dsdt_of(&cat(&[&one, &one])), &[]).unwrap();
    let ssdt = decide(&dsdt_of(&[]), &[&table(b"SSDT", &one)]).unwrap();
    for (line, expected) in [
        ("durable=0 net fsd served", [true, false, false]),
        ("durable=0 net fsd served no-poweroff", [false; 3]),
        ("durable=0 net fsd served acpi-poweroff", [true; 3]),
        (
            "durable=0 net fsd served no-poweroff acpi-poweroff",
            [false; 3],
        ),
        (
            "durable=0 net fsd served acpi-poweroff no-poweroff",
            [false; 3],
        ),
        ("acpi-test", [false; 3]),
        ("acpi-test acpi-poweroff", [true; 3]),
    ] {
        let policy = PowerPolicy::for_boot(line.as_bytes());
        assert_eq!(
            [strict, tolerant, ssdt].map(|f| policy.allows(f.form)),
            expected,
            "{line}"
        );
    }
}
