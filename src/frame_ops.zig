// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0

/// Concrete instruction boundary for capture and shared checked/fast execution.
/// Status 0 succeeds; 1 is stack overflow; 2 is out of gas. Failing checks leave
/// the stack prefix, height and gas unchanged. The caller owns disjoint storage
/// for all three parameters, a 1024-word stack allocation and an initialized
/// stack prefix of stack_len words.
pub fn pushZero(stack: [*]u256, stack_len: *usize, gas: *u64) u8 {
    if (stack_len.* >= 1024) return 1;
    if (gas.* < 2) return 2;
    gas.* -= 2;
    stack[stack_len.*] = 0;
    stack_len.* += 1;
    return 0;
}
