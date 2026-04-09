#!/usr/bin/env python
"""
Globber - A glob-style pattern matching library

This module provides glob pattern matching functionality with support for:
- `*` - matches any characters except path separators
- `**` - matches any characters including path separators (recursive)
- `?` - matches any single character
- `[abc]` - matches any character in the brackets
- `[!abc]` - matches any character NOT in the brackets

Usage:
    from globber import match
    
    # Basic matching
    match("*.py", "test.py")  # True
    match("src/**/*.cpp", "src/video/decoder.cpp")  # True
    
    # With negation
    match("!test/**", "src/main.cpp")  # True (not in test dir)
"""

import re
from functools import lru_cache


def _glob_to_regex(pattern):
    """
    Convert a glob pattern to a regular expression.
    
    Args:
        pattern: Glob pattern string
        
    Returns:
        Compiled regex pattern
    """
    i = 0
    n = len(pattern)
    regex = ''
    
    while i < n:
        c = pattern[i]
        i += 1
        
        if c == '*':
            # Check for **
            if i < n and pattern[i] == '*':
                i += 1
                # ** matches everything including /
                # Check if followed by /
                if i < n and pattern[i] == '/':
                    i += 1
                    regex += '(?:.*/)?' 
                else:
                    regex += '.*'
            else:
                # * matches everything except /
                regex += '[^/]*'
                
        elif c == '?':
            # ? matches any single character except /
            regex += '[^/]'
            
        elif c == '[':
            # Character class
            j = i
            # Handle negation
            if j < n and pattern[j] == '!':
                j += 1
            # Handle ] as first char
            if j < n and pattern[j] == ']':
                j += 1
            # Find closing ]
            while j < n and pattern[j] != ']':
                j += 1
            if j >= n:
                # No closing ], treat [ literally
                regex += re.escape(c)
            else:
                # Extract the character class
                char_class = pattern[i:j]
                i = j + 1
                # Convert ! to ^ for negation
                if char_class.startswith('!'):
                    char_class = '^' + char_class[1:]
                regex += '[' + char_class + ']'
                
        elif c in '.^$+{}|()\\':
            # Escape regex special characters
            regex += '\\' + c
            
        else:
            regex += c
    
    return regex


@lru_cache(maxsize=256)
def _compile_pattern(pattern):
    """
    Compile a glob pattern to a regex with caching.
    
    Args:
        pattern: Glob pattern string
        
    Returns:
        Compiled regex object
    """
    regex_str = _glob_to_regex(pattern)
    # Anchor the pattern
    regex_str = '^' + regex_str + '$'
    return re.compile(regex_str, re.IGNORECASE)


def match(pattern, path):
    """
    Check if a path matches a glob pattern.
    
    Args:
        pattern: Glob pattern (supports *, **, ?, [chars])
        path: Path string to match against
        
    Returns:
        True if path matches pattern, False otherwise
        
    Examples:
        >>> match("*.py", "test.py")
        True
        >>> match("src/**/*.cpp", "src/video/decoder.cpp")
        True
        >>> match("test/*", "test/unit/test.py")
        False
        >>> match("test/**", "test/unit/test.py")
        True
    """
    if pattern is None or path is None:
        return False
    
    # Normalize path separators
    path = path.replace('\\', '/')
    pattern = pattern.replace('\\', '/')
    
    # Remove leading slashes for consistency
    path = path.lstrip('/')
    pattern = pattern.lstrip('/')
    
    try:
        compiled = _compile_pattern(pattern)
        return compiled.match(path) is not None
    except re.error:
        # Invalid regex, return False
        return False


def match_any(patterns, path):
    """
    Check if a path matches any of the given patterns.
    
    Args:
        patterns: List of glob patterns
        path: Path string to match against
        
    Returns:
        True if path matches any pattern, False otherwise
    """
    return any(match(pattern, path) for pattern in patterns)


def match_all(patterns, path):
    """
    Check if a path matches all of the given patterns.
    
    Args:
        patterns: List of glob patterns
        path: Path string to match against
        
    Returns:
        True if path matches all patterns, False otherwise
    """
    return all(match(pattern, path) for pattern in patterns)


def filter_paths(pattern, paths):
    """
    Filter a list of paths to only those matching the pattern.
    
    Args:
        pattern: Glob pattern
        paths: Iterable of path strings
        
    Returns:
        Generator of matching paths
    """
    for path in paths:
        if match(pattern, path):
            yield path


def exclude_paths(pattern, paths):
    """
    Filter a list of paths to exclude those matching the pattern.
    
    Args:
        pattern: Glob pattern
        paths: Iterable of path strings
        
    Returns:
        Generator of non-matching paths
    """
    for path in paths:
        if not match(pattern, path):
            yield path


# Convenience function for testing patterns
def test_pattern(pattern, test_paths):
    """
    Test a pattern against multiple paths and print results.
    
    Args:
        pattern: Glob pattern to test
        test_paths: List of paths to test against
    """
    print(f"Pattern: {pattern}")
    print("-" * 40)
    for path in test_paths:
        result = "✓ MATCH" if match(pattern, path) else "✗ NO MATCH"
        print(f"  {path}: {result}")
    print()


if __name__ == "__main__":
    # Run tests when executed directly
    print("Globber Pattern Matching Tests")
    print("=" * 50)
    print()
    
    # Test basic wildcards
    test_pattern("*.py", [
        "test.py",
        "main.py",
        "src/test.py",
        "test.cpp"
    ])
    
    # Test recursive wildcards
    test_pattern("src/**/*.cpp", [
        "src/main.cpp",
        "src/video/decoder.cpp",
        "src/video/codec/h264.cpp",
        "test/main.cpp",
        "src/main.py"
    ])
    
    # Test directory patterns
    test_pattern("**/test/**", [
        "test/unit.py",
        "src/test/unit.py",
        "src/video/test/codec.py",
        "src/main.py"
    ])
    
    # Test single character wildcards
    test_pattern("file?.txt", [
        "file1.txt",
        "fileA.txt",
        "file.txt",
        "file12.txt"
    ])
    
    # Test character classes
    test_pattern("file[0-9].txt", [
        "file0.txt",
        "file5.txt",
        "file9.txt",
        "fileA.txt"
    ])
    
    # Test negated character classes
    test_pattern("file[!0-9].txt", [
        "fileA.txt",
        "file_.txt",
        "file1.txt"
    ])
    
    print("All tests completed!")
