/* AUTO-GENERATED 9-Feature Q14 Fixed-Point MLP Header (Proposal / academic_resource) */
#ifndef MLP_FINAL_H
#define MLP_FINAL_H
#include <linux/types.h>

static const __u64 MLP_CLIP_MAX[9] = {7886ULL, 7374681ULL, 601ULL, 6409ULL, 7786ULL, 3587ULL, 1022ULL, 1012ULL, 21ULL};
static const __s64 MLP_MEAN[9]     = {1745LL, 525107LL, 43LL, 854LL, 580LL, 92LL, 102LL, 316LL, 17LL};
static const __s64 MLP_SCALE[9]    = {9285LL, 19LL, 148295LL, 9959LL, 12426LL, 46767LL, 77410LL, 67756LL, 4684203LL};
static const __s64 MLP_B0[16]     = {2700LL, 6564LL, -1369LL, 9792LL, -5349LL, -1171LL, 16365LL, -4193LL, 3809LL, 9857LL, 7728LL, -7052LL, 11822LL, 3599LL, 4815LL, 4097LL};
static const __s64 MLP_W0[16][9]  = {
    {-9LL, -11LL, -25LL, -5LL, -15LL, 18LL, 9LL, 7LL, -17LL},
    {5LL, 4LL, -2LL, -19LL, 8LL, -7LL, -17LL, 13LL, 6LL},
    {0LL, 3LL, 4LL, 4LL, -1LL, 1LL, -6LL, 5LL, -5LL},
    {-4LL, -1LL, -5LL, -2LL, 13LL, -22LL, -1LL, 13LL, -11LL},
    {-6LL, 2LL, -7LL, 6LL, -6LL, 1LL, -28LL, 3LL, -5LL},
    {1LL, -7LL, -9LL, 14LL, 3LL, -6LL, -1LL, -14LL, 3LL},
    {-18LL, -14LL, 16LL, -9LL, -6LL, 10LL, -14LL, -1LL, 18LL},
    {1LL, -1LL, -2LL, 2LL, -5LL, 4LL, 15LL, 7LL, -9LL},
    {-4LL, -6LL, -22LL, -14LL, -13LL, 18LL, 11LL, 17LL, 10LL},
    {-2LL, 5LL, -17LL, -13LL, 17LL, -7LL, -13LL, 13LL, 0LL},
    {-15LL, -12LL, 4LL, -12LL, -3LL, -17LL, -15LL, -13LL, -9LL},
    {11LL, 4LL, 2LL, -5LL, 10LL, 6LL, 5LL, -2LL, 5LL},
    {11LL, -5LL, -15LL, 5LL, -3LL, -1LL, -13LL, -12LL, 10LL},
    {0LL, -5LL, -5LL, 1LL, -6LL, 10LL, -21LL, 0LL, -11LL},
    {2LL, -2LL, -15LL, 15LL, -4LL, 1LL, -12LL, -9LL, 9LL},
    {-6LL, -7LL, -11LL, -5LL, -14LL, 8LL, 9LL, 10LL, 0LL}
};
static const __s64 MLP_B1[6]       = {-27LL, 7459LL, -5263LL, -136LL, 6992LL, 11424LL};
static const __s64 MLP_W1[6][16]  = {
    {7578LL, -15613LL, -3521LL, 10388LL, -316LL, -11589LL, -7712LL, -16990LL, -23844LL, -4522LL, 8462LL, 4349LL, -6328LL, 12742LL, -23994LL, -3800LL},
    {-11708LL, -2462LL, -681LL, -16701LL, -6710LL, -5593LL, 19970LL, 2643LL, -16118LL, -16339LL, 12021LL, 1399LL, -8547LL, -5070LL, -9635LL, -7223LL},
    {8603LL, -8609LL, -1360LL, -16437LL, 5768LL, -2448LL, 12737LL, -7179LL, 12682LL, -5349LL, -18400LL, 5514LL, -4776LL, 14528LL, 100LL, 13831LL},
    {-4656LL, -8490LL, -2281LL, -13844LL, 2927LL, 13048LL, -844LL, -5622LL, -3989LL, -3733LL, -4278LL, 1011LL, 12202LL, 5695LL, 15967LL, -8825LL},
    {-16609LL, 16039LL, 346LL, 18499LL, 3591LL, -10867LL, 1898LL, -10823LL, -759LL, 11631LL, -6333LL, 8614LL, -946LL, 1842LL, 1191LL, -8737LL},
    {14893LL, -15675LL, -5696LL, 8928LL, -16452LL, -5394LL, -20195LL, 15892LL, 3458LL, -1326LL, -8158LL, -3484LL, -14493LL, -14956LL, -647LL, 9933LL}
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

    __s64 h[16];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int j = 0; j < 16; j++) {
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
        for (int j = 0; j < 16; j++) acc += (h[j] * MLP_W1[c][j]) >> 14;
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
