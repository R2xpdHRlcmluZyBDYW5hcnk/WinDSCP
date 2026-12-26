//! The same executable functions are compiled by Cargo and checked by Verus.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

// The DS field starts at bit 2 in the first IPv4 word, bit 6 in IPv6.
// A value outside 0..63 means pass through, including ambiguous ownership.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        mark >= 64 ==> out == old_word,
        !six ==> (out & 0xff03u16) == (old_word & 0xff03u16),
        six ==> (out & 0xf03fu16) == (old_word & 0xf03fu16),
        mark < 64 && !six ==> ((out >> 2u16) & 63u16) == (mark as u16),
        mark < 64 && six ==> ((out >> 6u16) & 63u16) == (mark as u16),
))]
pub fn tag(old_word: u16, mark: u8, six: bool) -> u16 {
    if mark >= 64 {
        return old_word;
    }
    let value = mark as u16;
    if six {
        let word = (old_word & 0xf03f) | (value << 6);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(value < 64u16 ==> (((old_word & 0xf03fu16) | (value << 6u16)) & 0xf03fu16)
                == (old_word & 0xf03fu16)) by(bit_vector);
            assert(value < 64u16 ==> ((((old_word & 0xf03fu16) | (value << 6u16)) >> 6u16) & 63u16)
                == value) by(bit_vector);
        }
        word
    } else {
        let word = (old_word & 0xff03) | (value << 2);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(value < 64u16 ==> (((old_word & 0xff03u16) | (value << 2u16)) & 0xff03u16)
                == (old_word & 0xff03u16)) by(bit_vector);
            assert(value < 64u16 ==> ((((old_word & 0xff03u16) | (value << 2u16)) >> 2u16) & 63u16)
                == value) by(bit_vector);
        }
        word
    }
}

// 0 means no candidate. A disagreement is absorbing, even on subsequent merges.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        a == 0 ==> out == b,
        b == 0 ==> out == a,
        a == b ==> out == a,
        a != 0 && b != 0 && a != b ==> out == 0xffffffffu32,
        a == 0xffffffffu32 || b == 0xffffffffu32 ==> out == 0xffffffffu32,
))]
pub fn merge(a: u32, b: u32) -> u32 {
    if a == 0 {
        b
    } else if b == 0 || a == b {
        a
    } else {
        u32::MAX
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out < 64 ==> owner > 4 && owner != 0xffffffffu32 && owner == selected && live && out == value,
        owner > 4 && owner != 0xffffffffu32 && owner == selected && live && value < 64 ==> out == value,
        owner <= 4 || owner == 0xffffffffu32 || owner != selected || !live || value >= 64 ==> out == 255,
))]
pub fn decision(owner: u32, selected: u32, live: bool, value: u8) -> u8 {
    if owner > 4 && owner != u32::MAX && owner == selected && live && value < 64 {
        value
    } else {
        255
    }
}

// Input booleans are exact matches in the validated rule file. Return the
// candidate index, or 5 for no eligible rule. A shared host vetoes fallback.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out <= 5,
        out == 0 <==> service && tenants == 1,
        service && tenants != 1 ==> out == 5,
        host && !(service && tenants == 1) ==> out == 5,
        out == 1 <==> !service && !host && app,
        out == 2 <==> !service && !host && !app && package,
        out == 3 <==> !service && !host && !app && !package && path,
        out == 4 <==> !service && !host && !app && !package && !path && name,
        !service && !app && !package && !path && !name ==> out == 5,
))]
pub fn select(
    service: bool,
    tenants: usize,
    host: bool,
    app: bool,
    package: bool,
    path: bool,
    name: bool,
) -> usize {
    if service {
        if tenants == 1 { 0 } else { 5 }
    } else if host {
        5
    } else if app {
        1
    } else if package {
        2
    } else if path {
        3
    } else if name {
        4
    } else {
        5
    }
}

// Walk from the packet owner toward the root. Only an opt-in rule can
// supply a value to a different process. A protected host ends the walk.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out <= 2,
        out == 1 <==> direct && (!ancestor || recursive),
        out == 2 <==> !(direct && (!ancestor || recursive)) && !blocked,
        out == 0 <==> !(direct && (!ancestor || recursive)) && blocked,
        !ancestor && direct ==> out == 1,
        ancestor && !recursive ==> out != 1,
))]
pub fn inheritance(direct: bool, recursive: bool, ancestor: bool, blocked: bool) -> u8 {
    if direct && (!ancestor || recursive) {
        1
    } else if blocked {
        0
    } else {
        2
    }
}

// Times are from the original Windows process handles. Zero exit means alive.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out <==> parent > 4 && parent != child && start > 0 && start < birth
            && (exit == 0 || birth <= exit),
        out ==> start < birth,
        start >= birth || (exit != 0 && exit < birth) ==> !out,
))]
pub fn parent_valid(parent: u32, child: u32, start: u64, birth: u64, exit: u64) -> bool {
    parent > 4 && parent != child && start > 0 && start < birth && (exit == 0 || birth <= exit)
}

// After an exact address/protocol/type/code match, an unidentified active
// endpoint vetoes a flow. Packet and event times are WinDivert QPC ticks.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out == 0 <==> at < start || (end != 0 && end < at),
        out > 4 && out != 0xffffffffu32 ==> out == pid && identified
            && start <= at && (end == 0 || at <= end),
        start <= at && (end == 0 || at <= end) && (pid <= 4 || !identified)
            ==> out == 0xffffffffu32,
        start <= at && (end == 0 || at <= end) && pid > 4 && identified ==> out == pid,
))]
pub fn flow_owner(pid: u32, identified: bool, start: u64, end: u64, at: u64) -> u32 {
    if at < start || (end != 0 && end < at) {
        0
    } else if pid <= 4 || !identified {
        u32::MAX
    } else {
        pid
    }
}

// WinDivert can announce another CONNECT as System while reinjecting a raw
// datagram. Limit suppression to a successful send of the exact same key.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out <==> pid == 4 && same_key && start > 0 && start <= event && event <= end,
        pid != 4 || !same_key || event < start || event > end ==> !out,
))]
pub fn feedback(pid: u32, same_key: bool, event: u64, start: u64, end: u64) -> bool {
    pid == 4 && same_key && start > 0 && start <= event && event <= end
}
