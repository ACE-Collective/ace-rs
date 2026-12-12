"""Compile the result without executing the subject's code."""

import py_compile

py_compile.compile("formats.py", doraise=True)
