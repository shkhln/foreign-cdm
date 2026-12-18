#pragma once

#ifdef KJ_DEBUG

#include <kj/debug.h>
#include <kj/time.h>
#include <kj/vector.h>

// adapted from KJ_LOG
#define KJ_LOG_WITH_TIMESTAMP(severity, ...) \
  for (bool _kj_shouldLog = kj::_::Debug::shouldLog(kj::LogSeverity::severity); _kj_shouldLog; _kj_shouldLog = false) \
    kj::_::Debug::log(__FILE__, __LINE__, kj::LogSeverity::severity, "," #__VA_ARGS__, \
      kj::systemPreciseMonotonicClock().now(), ##__VA_ARGS__)

static thread_local kj::Vector<const char*> chain;

#define TRACK_ENTRY(...) do { \
  chain.add(__func__); \
  KJ_LOG_WITH_TIMESTAMP(DBG, chain __VA_OPT__(,) __VA_ARGS__); \
} while (false)

#define TRACK_EXIT(...)  do { \
  KJ_LOG_WITH_TIMESTAMP(DBG, "exit", chain __VA_OPT__(,) __VA_ARGS__); \
  KJ_ASSERT(!chain.empty()); \
  chain.removeLast(); \
} while (false)

#else
#define TRACK_ENTRY(...) do {} while (false)
#define TRACK_EXIT(...)  do {} while (false)
#endif
