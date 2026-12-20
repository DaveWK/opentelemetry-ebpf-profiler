// Functions for the riscv64 .eh_frame test. This file is compiled twice: with
// frame pointers (NAME(x) is fp_x) and without (NAME(x) is nofp_x).

extern int ext(int *p);

// A leaf function. With frame pointers it saves s0, but not ra.
__attribute__((noinline)) int NAME(leaf)(const int *p, int n)
{
  int sum = 0;
  for (int i = 0; i < n; i++) {
    sum += p[i] * i;
  }
  return sum;
}

// A function with a fixed frame.
__attribute__((noinline)) int NAME(nonleaf)(int n)
{
  int buf[32];
  for (int i = 0; i < 32; i++) {
    buf[i] = n + i;
  }
  return ext(buf) + NAME(leaf)(buf, n);
}

// A function with a dynamic frame: s0 is the CFA base register in both variants.
__attribute__((noinline)) int NAME(dynamic)(int n)
{
  int buf[n];
  for (int i = 0; i < n; i++) {
    buf[i] = i;
  }
  return ext(buf) + NAME(nonleaf)(n);
}

// A function with variable arguments: the register save area is between the
// CFA and the saved ra.
__attribute__((noinline)) int NAME(variadic)(int n, ...)
{
  __builtin_va_list ap;
  int sum = 0;
  __builtin_va_start(ap, n);
  for (int i = 0; i < n; i++) {
    sum += __builtin_va_arg(ap, int);
  }
  __builtin_va_end(ap);
  return sum + NAME(dynamic)(n);
}
