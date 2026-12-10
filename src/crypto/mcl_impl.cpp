/* Copyright (C) 2026 OKcontract Pte. Ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <cmath>
/* musl exposes HUGE as a legacy math macro; upstream glv.hpp uses that name
 * for a local allocation alignment. Keep the pinned source unmodified. */
#ifdef HUGE
#undef HUGE
#endif
#include "../../third_party/mcl/src/fp.cpp"
