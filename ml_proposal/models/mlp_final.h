/* AUTO-GENERATED 9-Feature Q14 Fixed-Point MLP Header (LAPIS+A, bpf/amod.h) */
#ifndef MLP_FINAL_H
#define MLP_FINAL_H
#include <linux/types.h>
#include "lapis_prim.h"

static const __u64 MLP_CLIP_MAX[9] = {216ULL, 267ULL, 216ULL, 216ULL, 216ULL, 216ULL, 216ULL, 65535ULL, 239ULL};
static const __s64 MLP_MEAN[9]     = {53LL, 114LL, 7LL, 19LL, 25LL, 6LL, 21LL, 281LL, 14LL};
static const __s64 MLP_SCALE[9]    = {895708LL, 684446LL, 1160842LL, 670640LL, 869737LL, 1052118LL, 1453813LL, 8227LL, 2386020LL};
static const __s64 MLP_B0[8]     = {-1191LL, 14302LL, 20275LL, 17114LL, 30050LL, 2127LL, 4918LL, 2015LL};
static const __s64 MLP_W0[8][9]  = {
    {-2352LL, -2711LL, -3437LL, -1361LL, -5745LL, -4128LL, -4952LL, -7650LL, -1928LL},
    {1900LL, 45LL, -1892LL, 3551LL, 303LL, 2481LL, 165LL, -3448LL, -1017LL},
    {-698LL, -3034LL, -4244LL, -1301LL, 5915LL, 5294LL, 502LL, -2545LL, -458LL},
    {3217LL, 5564LL, -10163LL, 2545LL, 2339LL, -677LL, -4263LL, -1157LL, 9102LL},
    {415LL, 14LL, 4721LL, 2133LL, -6253LL, -4412LL, 1720LL, -4875LL, -3096LL},
    {-818LL, 873LL, -7965LL, -4515LL, -6772LL, 4946LL, 4415LL, 2840LL, 4880LL},
    {-4550LL, 1526LL, -5893LL, -3229LL, 7084LL, -3964LL, 1893LL, 5077LL, 4865LL},
    {859LL, 1166LL, -3052LL, -4639LL, -3612LL, -3024LL, 4934LL, 2073LL, -2779LL}
};
static const __s64 MLP_B1[6]       = {-10770LL, 20453LL, -9273LL, -16085LL, -11041LL, -16941LL};
static const __s64 MLP_W1[6][8]  = {
    {6580LL, 2523LL, 7373LL, -7087LL, 586LL, -5580LL, 2179LL, -3486LL},
    {-1771LL, -3074LL, -4852LL, -6235LL, 8181LL, -10925LL, -8183LL, -7149LL},
    {-5157LL, 3328LL, 572LL, -1455LL, -4775LL, 6654LL, -1629LL, -4933LL},
    {-1077LL, 2503LL, -2498LL, 4400LL, 1374LL, -441LL, -2519LL, -848LL},
    {-3737LL, -1681LL, 2488LL, 1458LL, -7177LL, -3552LL, 9258LL, -3274LL},
    {-8378LL, -961LL, -654LL, -3368LL, -1161LL, 2263LL, 4231LL, 4994LL}
};

static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)
{
    __s64 xq[9];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < 9; i++) {
        __u64 v = i == 7 ? features[i] : q_log2(features[i]);
        if (v > MLP_CLIP_MAX[i]) v = MLP_CLIP_MAX[i];
        __s64 diff = (__s64)v - MLP_MEAN[i];
        __s64 prod = diff * MLP_SCALE[i];
        if (prod > 536854528LL) prod = 536854528LL;
        else if (prod < -536870912LL) prod = -536870912LL;
        xq[i] = prod >> 14;
    }

    __s64 h[8];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int j = 0; j < 8; j++) {
        __s64 acc = MLP_B0[j] * 256;
#ifdef __clang__
        #pragma clang loop unroll(disable)
#endif
        for (int i = 0; i < 9; i++) acc += xq[i] * MLP_W0[j][i];
        h[j] = acc > 0 ? acc >> 8 : 0;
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
        for (int j = 0; j < 8; j++) acc += (h[j] * MLP_W1[c][j]) >> 12;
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
