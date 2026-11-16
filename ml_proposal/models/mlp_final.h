/* AUTO-GENERATED 9-Feature Q14 Fixed-Point MLP Header (Proposal / academic_resource) */
#ifndef MLP_FINAL_H
#define MLP_FINAL_H
#include <linux/types.h>

static const __u64 MLP_CLIP_MAX[9] = {7529ULL, 5592268ULL, 601ULL, 6409ULL, 7435ULL, 3319ULL, 1021ULL, 1012ULL, 23ULL};
static const __s64 MLP_MEAN[9]     = {1637LL, 481138LL, 45LL, 792LL, 538LL, 100LL, 90LL, 302LL, 17LL};
static const __s64 MLP_SCALE[9]    = {9499LL, 21LL, 141918LL, 10480LL, 12663LL, 44408LL, 82960LL, 70261LL, 4680277LL};
static const __s64 MLP_B0[12]     = {-1143LL, -2702LL, 6638LL, -8668LL, 5815LL, 12561LL, 4345LL, 15631LL, 14028LL, -214LL, 7423LL, -526LL};
static const __s64 MLP_W0[12][9]  = {
    {-8LL, 2LL, 6LL, -12LL, -3LL, -10LL, -17LL, -8LL, -3LL},
    {1LL, -11LL, 13LL, -13LL, -11LL, -15LL, -3LL, -11LL, 3LL},
    {-1LL, -4LL, -16LL, -6LL, 9LL, 8LL, 12LL, 13LL, -7LL},
    {4LL, -2LL, 4LL, 1LL, 9LL, 0LL, 1LL, -1LL, -4LL},
    {-9LL, -10LL, -7LL, -5LL, 1LL, 2LL, 11LL, 10LL, -12LL},
    {-9LL, 5LL, -22LL, -9LL, 13LL, -6LL, -20LL, 6LL, 1LL},
    {-14LL, -6LL, 9LL, -12LL, -7LL, -14LL, 7LL, -11LL, -8LL},
    {13LL, -10LL, -16LL, 15LL, 0LL, -1LL, -16LL, -4LL, 3LL},
    {-1LL, 7LL, -3LL, -10LL, -1LL, -2LL, 2LL, 14LL, 7LL},
    {-5LL, -11LL, 2LL, -6LL, -12LL, 19LL, -6LL, 1LL, 1LL},
    {-8LL, -5LL, 4LL, -2LL, -16LL, 13LL, -12LL, 4LL, 3LL},
    {3LL, -6LL, 15LL, -4LL, -6LL, -4LL, -6LL, -2LL, 1LL}
};
static const __s64 MLP_B1[6]       = {980LL, 1046LL, -890LL, 5743LL, 2836LL, 9143LL};
static const __s64 MLP_W1[6][12]  = {
    {10451LL, -524LL, -14722LL, -6542LL, -1472LL, 13231LL, 6949LL, -3741LL, -11980LL, -3447LL, -6639LL, -448LL},
    {16414LL, 16054LL, -14922LL, 6143LL, -16166LL, -17883LL, 10091LL, -9338LL, -8236LL, -2373LL, -3745LL, 9256LL},
    {-7132LL, -18015LL, 1907LL, 5967LL, -1861LL, -1710LL, -12642LL, -7031LL, -99LL, 16378LL, 17299LL, -4855LL},
    {-11938LL, -2948LL, -11510LL, -7783LL, -5626LL, -5595LL, -388LL, 15935LL, -16902LL, -10367LL, 2413LL, -1686LL},
    {-5086LL, -14625LL, 3437LL, 6947LL, -9005LL, 18720LL, -11351LL, -4246LL, 9184LL, -6625LL, -12788LL, -12276LL},
    {-14788LL, -5149LL, 13088LL, -1262LL, 2717LL, -14609LL, 5372LL, -13321LL, -193LL, -17739LL, -6143LL, 3340LL}
};

static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)
{
    __s64 xq[9];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < 9; i++) {
        __u64 v = features[i];
        if (v > MLP_CLIP_MAX[i]) v = MLP_CLIP_MAX[i];
        __s64 diff = (__s64)v - MLP_MEAN[i];
        __s64 prod = diff * MLP_SCALE[i];
        if (prod > 536854528LL) prod = 536854528LL;
        else if (prod < -536870912LL) prod = -536870912LL;
        xq[i] = prod >> 14;
    }

    __s64 h[12];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int j = 0; j < 12; j++) {
        __s64 acc = MLP_B0[j];
#ifdef __clang__
        #pragma clang loop unroll(disable)
#endif
        for (int i = 0; i < 9; i++) acc += xq[i] * MLP_W0[j][i];
        h[j] = acc > 0 ? acc : 0;
    }

    int best_c = 0;
    __s64 best_s = 0;
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int c = 0; c < 6; c++) {
        __s64 acc = MLP_B1[c];
#ifdef __clang__
        #pragma clang loop unroll(disable)
#endif
        for (int j = 0; j < 12; j++) acc += (h[j] * MLP_W1[c][j]) >> 14;
        if (c == 0 || acc > best_s) { best_s = acc; best_c = c; }
    }
    return best_c;
}

static __inline__ __attribute__((always_inline)) int mlp_final_predict(const int *f)
{
    __u64 u[9];
    #pragma unroll
    for (int i = 0; i < 9; i++) u[i] = f[i] > 0 ? (__u64)f[i] : 0ULL;
    return predict_ddos(u);
}
#endif
