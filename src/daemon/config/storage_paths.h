#ifndef LAPIS_STORAGE_PATHS_H
#define LAPIS_STORAGE_PATHS_H
#include <stddef.h>

/* Read-only startup preflight, before socket claims, truncation or cleanup. */
int validate_storage_paths(const char *object, const char *events, const char *lease,
                           char *why, size_t size);
#endif
