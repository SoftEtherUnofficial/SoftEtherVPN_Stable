/*
 * iOS Compatibility Header for readline/history.h
 * 
 * iOS doesn't have readline library.
 * SoftEther uses history for CLI mode which is not used on iOS.
 */

#ifndef _READLINE_HISTORY_H_
#define _READLINE_HISTORY_H_

#ifdef UNIX_IOS

// Stub history functions
static inline void add_history(const char *line) {
    (void)line;
}

static inline void using_history(void) {
}

#endif // UNIX_IOS

#endif // _READLINE_HISTORY_H_
