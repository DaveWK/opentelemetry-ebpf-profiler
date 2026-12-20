// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A minimal runtime for a static riscv64 Linux program without a C library: the
// entry point, exit, memcpy, memset and a printf to standard output.

#pragma once
#include <stdarg.h>

#define RT_SYS_WRITE      64
#define RT_SYS_EXIT_GROUP 94

static long rt_syscall3(long nr, long arg0, long arg1, long arg2)
{
  register long a0 __asm__("a0") = arg0;
  register long a1 __asm__("a1") = arg1;
  register long a2 __asm__("a2") = arg2;
  register long a7 __asm__("a7") = nr;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
  return a0;
}

__attribute__((noreturn)) static void rt_exit(int code)
{
  for (;;) {
    rt_syscall3(RT_SYS_EXIT_GROUP, code, 0, 0);
  }
}

// The compiler may emit calls of memcpy and memset. The volatile accesses keep it
// from turning these loops into calls of themselves.
void *memcpy(void *dst, const void *src, __SIZE_TYPE__ n)
{
  volatile unsigned char *d = dst;
  const unsigned char *s    = src;
  while (n--) {
    *d++ = *s++;
  }
  return dst;
}

void *memset(void *dst, int c, __SIZE_TYPE__ n)
{
  volatile unsigned char *d = dst;
  while (n--) {
    *d++ = (unsigned char)c;
  }
  return dst;
}

struct rt_out {
  char buf[256];
  int len;
};

static void rt_flush(struct rt_out *o)
{
  int off = 0;
  while (off < o->len) {
    long n = rt_syscall3(RT_SYS_WRITE, 1, (long)(o->buf + off), o->len - off);
    if (n <= 0) {
      break;
    }
    off += (int)n;
  }
  o->len = 0;
}

static void rt_putc(struct rt_out *o, char c)
{
  if (o->len == (int)sizeof(o->buf)) {
    rt_flush(o);
  }
  o->buf[o->len++] = c;
}

// rt_vprintf supports the conversions d, i, u, x, X, p, s, c and %, with the flags
// '#', '0' and '-', a field width, and the length modifiers h, hh, l, ll and z.
static void rt_vprintf(const char *fmt, va_list va)
{
  struct rt_out o = {.len = 0};
  for (; *fmt; fmt++) {
    if (*fmt != '%') {
      rt_putc(&o, *fmt);
      continue;
    }
    int alt = 0, zero = 0, left = 0, width = 0, lng = 0;
    for (;; fmt++) {
      if (fmt[1] == '#') {
        alt = 1;
      } else if (fmt[1] == '0') {
        zero = 1;
      } else if (fmt[1] == '-') {
        left = 1;
      } else {
        break;
      }
    }
    while (fmt[1] >= '0' && fmt[1] <= '9') {
      width = width * 10 + (*++fmt - '0');
    }
    while (fmt[1] == 'h' || fmt[1] == 'l' || fmt[1] == 'z') {
      lng += *++fmt != 'h';
    }
    char tmp[24];
    const char *s = tmp;
    int len = 0, neg = 0, base = 10, upper = 0;
    unsigned long long v = 0;
    switch (*++fmt) {
    case 'd':
    case 'i': {
      long long x = lng ? va_arg(va, long long) : va_arg(va, int);
      neg         = x < 0;
      v           = neg ? -(unsigned long long)x : (unsigned long long)x;
      break;
    }
    case 'X': upper = 1; // fallthrough
    case 'x': base = 16; // fallthrough
    case 'u': v = lng ? va_arg(va, unsigned long long) : va_arg(va, unsigned int); break;
    case 'p':
      v    = (unsigned long long)va_arg(va, void *);
      base = 16;
      alt  = 1;
      break;
    case 's':
      s = va_arg(va, const char *);
      if (!s) {
        s = "(null)";
      }
      while (s[len]) {
        len++;
      }
      base = 0;
      break;
    case 'c':
      tmp[0] = (char)va_arg(va, int);
      len    = 1;
      base   = 0;
      break;
    case '%':
      tmp[0] = '%';
      len    = 1;
      base   = 0;
      break;
    default: // An unsupported conversion is printed as it is.
      rt_putc(&o, '%');
      if (!*fmt) {
        fmt--;
        continue;
      }
      rt_putc(&o, *fmt);
      continue;
    }
    const char *prefix = "";
    if (base) {
      const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
      char *p            = tmp + sizeof(tmp);
      do {
        *--p = digits[v % base];
        v /= base;
      } while (v);
      s   = p;
      len = (int)(tmp + sizeof(tmp) - p);
      if (neg) {
        prefix = "-";
      } else if (alt && base == 16 && !(len == 1 && *s == '0')) {
        prefix = upper ? "0X" : "0x";
      }
    } else {
      zero = 0;
    }
    int plen = 0;
    while (prefix[plen]) {
      plen++;
    }
    int pad = width - len - plen;
    if (!left && !zero) {
      for (; pad > 0; pad--) {
        rt_putc(&o, ' ');
      }
    }
    for (int i = 0; i < plen; i++) {
      rt_putc(&o, prefix[i]);
    }
    if (!left) {
      for (; pad > 0; pad--) {
        rt_putc(&o, '0');
      }
    }
    for (int i = 0; i < len; i++) {
      rt_putc(&o, s[i]);
    }
    for (; pad > 0; pad--) {
      rt_putc(&o, ' ');
    }
  }
  rt_flush(&o);
}

__attribute__((format(printf, 1, 2))) static void rt_printf(const char *fmt, ...)
{
  va_list va;
  va_start(va, fmt);
  rt_vprintf(fmt, va);
  va_end(va);
}

int main(int argc, char **argv);

// rt_start is called by _start with the initial stack pointer, where the kernel
// put argc and the argv array.
__attribute__((used, noreturn)) void rt_start(long *sp)
{
  rt_exit(main((int)sp[0], (char **)(sp + 1)));
}

__asm__(".text\n"
        ".globl _start\n"
        "_start:\n"
        "  mv a0, sp\n"
        "  call rt_start\n");
