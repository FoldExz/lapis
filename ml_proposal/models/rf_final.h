/* AUTO-GENERATED 9-Feature Random Forest Header (Proposal / academic_resource) */
#ifndef RF_FINAL_H
#define RF_FINAL_H
#include <linux/types.h>

static __inline__ __attribute__((always_inline)) int rf_tree_0(const __u64 *features)
{
    if (!features) return 0;
    if (features[2] <= 23ULL) {
        if (features[5] <= 39ULL) {
            if (features[4] <= 129ULL) {
                if (features[7] <= 129ULL) {
                    if (features[6] <= 16ULL) {
                        return 0;
                    } else {
                        return 3;
                    }
                } else {
                    if (features[1] <= 118393ULL) {
                        if (features[6] <= 75ULL) {
                            if (features[7] <= 205ULL) {
                                if (features[8] <= 14ULL) {
                                    return 0;
                                } else {
                                    return 1;
                                }
                            } else {
                                return 0;
                            }
                        } else {
                            if (features[2] <= 0ULL) {
                                return 5;
                            } else {
                                return 5;
                            }
                        }
                    } else {
                        if (features[0] <= 2010ULL) {
                            return 5;
                        } else {
                            return 3;
                        }
                    }
                }
            } else {
                if (features[5] <= 1ULL) {
                    return 4;
                } else {
                    return 4;
                }
            }
        } else {
            return 2;
        }
    } else {
        return 1;
    }
}

static __inline__ __attribute__((always_inline)) int rf_tree_1(const __u64 *features)
{
    if (!features) return 0;
    if (features[2] <= 23ULL) {
        if (features[0] <= 1650ULL) {
            if (features[6] <= 76ULL) {
                if (features[8] <= 13ULL) {
                    if (features[0] <= 599ULL) {
                        if (features[4] <= 101ULL) {
                            return 0;
                        } else {
                            return 4;
                        }
                    } else {
                        return 4;
                    }
                } else {
                    if (features[4] <= 96ULL) {
                        if (features[5] <= 31ULL) {
                            if (features[1] <= 43767ULL) {
                                return 1;
                            } else {
                                return 3;
                            }
                        } else {
                            return 2;
                        }
                    } else {
                        if (features[8] <= 14ULL) {
                            return 4;
                        } else {
                            return 4;
                        }
                    }
                }
            } else {
                if (features[8] <= 11ULL) {
                    return 5;
                } else {
                    return 5;
                }
            }
        } else {
            if (features[3] <= 1271ULL) {
                if (features[4] <= 804ULL) {
                    return 2;
                } else {
                    return 4;
                }
            } else {
                if (features[3] <= 2621ULL) {
                    return 3;
                } else {
                    return 3;
                }
            }
        }
    } else {
        return 1;
    }
}

static __inline__ __attribute__((always_inline)) int rf_tree_2(const __u64 *features)
{
    if (!features) return 0;
    if (features[6] <= 76ULL) {
        if (features[2] <= 23ULL) {
            if (features[4] <= 127ULL) {
                if (features[8] <= 14ULL) {
                    return 0;
                } else {
                    if (features[5] <= 32ULL) {
                        if (features[7] <= 166ULL) {
                            return 3;
                        } else {
                            return 3;
                        }
                    } else {
                        return 2;
                    }
                }
            } else {
                if (features[4] <= 186ULL) {
                    return 4;
                } else {
                    return 4;
                }
            }
        } else {
            return 1;
        }
    } else {
        return 5;
    }
}

static __inline__ __attribute__((always_inline)) int rf_tree_3(const __u64 *features)
{
    if (!features) return 0;
    if (features[5] <= 39ULL) {
        if (features[8] <= 13ULL) {
            if (features[6] <= 75ULL) {
                if (features[4] <= 211ULL) {
                    return 0;
                } else {
                    if (features[6] <= 18ULL) {
                        return 4;
                    } else {
                        return 4;
                    }
                }
            } else {
                return 5;
            }
        } else {
            if (features[3] <= 140ULL) {
                if (features[4] <= 96ULL) {
                    return 1;
                } else {
                    if (features[2] <= 0ULL) {
                        return 4;
                    } else {
                        return 4;
                    }
                }
            } else {
                if (features[4] <= 19ULL) {
                    return 3;
                } else {
                    return 3;
                }
            }
        }
    } else {
        return 2;
    }
}

static __inline__ __attribute__((always_inline)) int rf_tree_4(const __u64 *features)
{
    if (!features) return 0;
    if (features[6] <= 75ULL) {
        if (features[5] <= 39ULL) {
            if (features[2] <= 23ULL) {
                if (features[3] <= 185ULL) {
                    if (features[7] <= 310ULL) {
                        if (features[3] <= 18ULL) {
                            if (features[0] <= 172ULL) {
                                return 0;
                            } else {
                                if (features[6] <= 24ULL) {
                                    return 4;
                                } else {
                                    return 4;
                                }
                            }
                        } else {
                            return 0;
                        }
                    } else {
                        if (features[0] <= 276ULL) {
                            return 0;
                        } else {
                            return 4;
                        }
                    }
                } else {
                    if (features[2] <= 0ULL) {
                        return 3;
                    } else {
                        return 3;
                    }
                }
            } else {
                return 1;
            }
        } else {
            return 2;
        }
    } else {
        return 5;
    }
}

static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)
{
    int votes[6] = {0, 0, 0, 0, 0, 0};
    { int p = rf_tree_0(features); if (p >= 0 && p < 6) votes[p]++; }
    { int p = rf_tree_1(features); if (p >= 0 && p < 6) votes[p]++; }
    { int p = rf_tree_2(features); if (p >= 0 && p < 6) votes[p]++; }
    { int p = rf_tree_3(features); if (p >= 0 && p < 6) votes[p]++; }
    { int p = rf_tree_4(features); if (p >= 0 && p < 6) votes[p]++; }
    int best_c = 0, best_v = votes[0];
    #pragma unroll
    for (int c = 1; c < 6; c++) {
        if (votes[c] > best_v) { best_v = votes[c]; best_c = c; }
    }
    return best_c;
}
static __inline__ __attribute__((always_inline)) int rf_final_predict(const int *f, int n)
{
    (void)n; __u64 u[9];
    #pragma unroll
    for (int i = 0; i < 9; i++) u[i] = f[i] > 0 ? (__u64)f[i] : 0ULL;
    return predict_ddos(u);
}
#endif
