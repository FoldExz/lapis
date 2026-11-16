#ifndef DT_FINAL_H
#define DT_FINAL_H
#include <linux/types.h>
static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)
{
    if (!features) return 0;
    if (features[3] <= 151ULL) {
        if (features[4] <= 129ULL) {
            if (features[2] <= 23ULL) {
                if (features[6] <= 78ULL) {
                    if (features[5] <= 39ULL) {
                        if (features[2] <= 13ULL) {
                            return 0;
                        } else {
                            return 0;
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
            return 4;
        }
    } else {
        return 3;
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
