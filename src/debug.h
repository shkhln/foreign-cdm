#pragma once

#ifdef KJ_DEBUG
// does not really work with fibers properly
static thread_local kj::Vector<const char*> chain;
#define TRACK_ENTRY(...) do { chain.add(__func__); KJ_DLOG(DBG, chain __VA_OPT__(,) __VA_ARGS__); } while (false)
#define TRACK_EXIT(...)  do { KJ_DLOG(DBG, "exit", chain __VA_OPT__(,) __VA_ARGS__); chain.removeLast(); } while (false)
#else
#define TRACK_ENTRY(...) do {} while (false)
#define TRACK_EXIT(...)  do {} while (false)
#endif
