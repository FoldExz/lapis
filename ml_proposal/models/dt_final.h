#ifndef DT_FINAL_H
#define DT_FINAL_H
#include <linux/types.h>
static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)
{
    if (!features) return 0;
    if (features[0] <= 144ULL) {
        if (features[1] <= 33699ULL) {
            if (features[2] <= 12ULL) {
                return 0;
            } else {
                if (features[1] <= 21375ULL) {
                    return 0;
                } else {
                    return 1;
                }
            }
        } else {
            if (features[4] <= 32ULL) {
                if (features[5] <= 19ULL) {
                    return 5;
                } else {
                    return 2;
                }
            } else {
                return 4;
            }
        }
    } else {
        if (features[4] <= 71ULL) {
            if (features[0] <= 2342ULL) {
                if (features[2] <= 14ULL) {
                    if (features[6] <= 58ULL) {
                        if (features[5] <= 29ULL) {
                            if (features[2] <= 0ULL) {
                                return 3;
                            } else {
                                if (features[1] <= 76009ULL) {
                                    return 0;
                                } else {
                                    return 3;
                                }
                            }
                        } else {
                            return 2;
                        }
                    } else {
                        return 5;
                    }
                } else {
                    return 1;
                }
            } else {
                if (features[5] <= 1421ULL) {
                    return 3;
                } else {
                    return 2;
                }
            }
        } else {
            if (features[2] <= 8ULL) {
                return 4;
            } else {
                return 0;
            }
        }
    }
}

static __inline__ __attribute__((always_inline)) int dt_final_predict(const int *f, int n)
{
 (void)n; __u64 u[9];
 #pragma unroll
 for(int i=0;i<9;i++) u[i]=f[i]>0?(__u64)f[i]:0ULL;
 return predict_ddos(u);
}
#endif
