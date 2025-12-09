/*
 * iOS Compatibility Header for readline/readline.h
 * 
 * iOS doesn't have readline library.
 * SoftEther uses readline for CLI mode which is not used on iOS.
 */

#ifndef _READLINE_READLINE_H_
#define _READLINE_READLINE_H_

#ifdef UNIX_IOS

// Stub readline function
static inline char *readline(const char *prompt) {
    (void)prompt;
    return NULL;
}

#endif // UNIX_IOS

#endif // _READLINE_READLINE_H_
