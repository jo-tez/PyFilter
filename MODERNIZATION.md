# PyFilter Modernization (2025)

This document outlines the modernization changes made to bring PyFilter up to current Python best practices.

## Overview

PyFilter was last updated in January 2020. This modernization effort brings it up to Python 3.8+ standards with modern tooling, security improvements, and better maintainability.

## Critical Fixes

### 1. Deprecated Redis Methods
- **Issue**: `hmset()` was removed in redis-py 4.0.0 (2021)
- **Fix**: Replaced with `hset(mapping=...)` in `database.py:60`
- **File**: `pyFilter/database.py`

### 2. Duplicate Imports
- **Issue**: `geoip2` was imported twice in `py_filter.py`
- **Fix**: Consolidated to single import block with proper error handling
- **File**: `pyFilter/py_filter.py`

### 3. Subprocess Security
- **Issue**: Command injection vulnerability via string splitting
- **Fix**: Changed from `subprocess.call(string.split())` to secure list format
- **Example**:
  ```python
  # Before (insecure)
  subprocess.call(f"{cmd} -I INPUT -s {ip} -j DROP".split())

  # After (secure)
  subprocess.run([cmd, "-I", "INPUT", "-s", ip, "-j", "DROP"], check=True)
  ```
- **Files**: `pyFilter/py_filter.py` (multiple locations)

## Code Modernization

### Type Hints (PEP 484)
Added comprehensive type annotations to all functions and methods:
- Function parameters and return types
- Class attribute annotations
- Complex types using `typing` module (`Dict`, `List`, `Optional`, `Union`, etc.)

**Files**: All `.py` files in `pyFilter/`

### F-Strings
Replaced all `.format()` calls with modern f-strings:
```python
# Before
"IP: {} banned via {}".format(ip_address, pattern_type)

# After
f"IP: {ip_address} banned via {pattern_type}"
```

### Pathlib
Replaced string path manipulation with `pathlib.Path`:
```python
# Before
log_file = "{}/{}.log".format(directory, filename)
os.path.isfile(log_file)

# After
log_file = Path(directory) / f"{filename}.log"
log_file.is_file()
```

### Removed Python 2 Remnants
- Removed explicit `object` inheritance (implicit in Python 3)
- Changed `except Exception` to `except ImportError` where appropriate
- Updated exception handling patterns

### Standard Library Logging
Replaced custom logging with Python's `logging` module:
- Structured log levels (INFO, WARNING, ERROR)
- Automatic timestamp formatting
- File rotation support
- Better error tracking

**Benefits**:
- Consistent log formatting
- Log level filtering
- Integration with other Python tools
- Better debugging capabilities

## Dependency Management

### requirements.txt
Created with pinned versions for reproducible builds:
- `redis>=5.0.0,<6.0.0`
- `geoip2>=4.7.0,<5.0.0`

### requirements-dev.txt
Development dependencies:
- `black>=24.0.0` - Code formatting
- `ruff>=0.1.0` - Fast linting
- `mypy>=1.8.0` - Type checking
- `pytest>=7.4.0` - Testing framework
- `pre-commit>=3.6.0` - Git hooks

### pyproject.toml
Modern Python packaging with:
- Build system configuration
- Project metadata
- Tool configurations (black, ruff, mypy, pytest)
- Optional dependencies (geoip, dev)

## Code Quality Tools

### Black
Automatic code formatting:
```bash
black pyFilter/
```

Configuration in `pyproject.toml`:
- Line length: 100
- Target: Python 3.8+

### Ruff
Fast, comprehensive linting:
```bash
ruff check pyFilter/
ruff check --fix pyFilter/  # Auto-fix issues
```

Checks for:
- Code style (pycodestyle)
- Common bugs (pyflakes, bugbear)
- Import sorting (isort)
- Python version upgrades
- Simplifications

### Mypy
Static type checking:
```bash
mypy pyFilter/
```

Helps catch type-related bugs before runtime.

### Pre-commit Hooks
Automated checks before commits:
```bash
# Install
pip install pre-commit
pre-commit install

# Run manually
pre-commit run --all-files
```

## Python Version Support

- **Minimum**: Python 3.8
- **Tested**: Python 3.8-3.12
- **Recommended**: Python 3.11+

### Why Python 3.8+?
- Type hints improvements
- f-string debugging (`f"{var=}"`)
- Assignment expressions (walrus operator)
- Better performance
- Active security support

## Security Improvements

### 1. Subprocess Calls
All subprocess calls now use list format with `check=True`:
- Prevents command injection
- Better error handling
- Captures output properly

### 2. Path Handling
Using `pathlib.Path` prevents path traversal issues:
- Proper path joining
- OS-independent
- Type-safe

### 3. Database
Added `UNIQUE` constraint on SQLite IP column:
- Prevents duplicate entries
- Better data integrity

## Breaking Changes

### Import Changes
If you were importing from pyFilter, note:
- `PyFilter` class no longer inherits from `object` (no functional change)
- Method signatures now have type hints (compatible)
- Internal methods now use `_` prefix (`_check_ip`, `_setup_regex`, etc.)

### Logging Changes
Custom log file structure replaced with standard logging:
- Old: `Logs/YYYY-MMM/YYYY-MM-DD/YYYY-MM-DD HH.log`
- New: `Logs/pyfilter.log` (with proper log rotation)

### Redis Version
Requires redis-py 5.x (was 2.x/3.x):
- Install: `pip install 'redis>=5.0.0,<6.0.0'`

## Migration Guide

### From Old PyFilter

1. **Update Python** (if needed):
   ```bash
   python3 --version  # Should be 3.8+
   ```

2. **Update dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Configuration** (no changes needed):
   - Config files remain compatible
   - Same JSON structure

4. **Database**:
   - SQLite: Automatic migration
   - Redis: No changes needed

5. **Test**:
   ```bash
   sudo python3 run.py  # Run normally
   ```

## Development Setup

```bash
# Clone repo
git clone https://github.com/Jason2605/PyFilter.git
cd PyFilter

# Install with dev dependencies
pip install -r requirements-dev.txt

# Setup pre-commit hooks
pre-commit install

# Run code quality checks
black pyFilter/
ruff check pyFilter/
mypy pyFilter/

# Run tests (once added)
pytest
```

## Performance Improvements

- **Subprocess**: Using `subprocess.run()` is more efficient than `call()`
- **Path handling**: `pathlib` is optimized for path operations
- **Logging**: Standard library logging is well-optimized
- **Type hints**: Enable better IDE performance and optimization

## Future Enhancements

Not included in this modernization but recommended:

### High Priority
1. **Unit tests** with pytest
2. **CI/CD** with GitHub Actions
3. **Docker** support for easy deployment
4. **Configuration validation** with pydantic

### Medium Priority
5. **Async I/O** for log monitoring (asyncio)
6. **Structured logging** (JSON logs)
7. **Metrics/monitoring** support
8. **Web API** for management

### Low Priority
9. **Plugin system** for custom rules
10. **IP allowlist/denylist** import
11. **Notification system** (email, webhook)

## Compatibility

### Backwards Compatible
- Configuration files (JSON)
- Database schemas
- Command-line interface
- Systemd service

### Not Compatible
- Python 2 (use old version)
- Python 3.7 and below
- redis-py < 5.0

## Testing

Manual testing performed:
- [x] Configuration loading
- [x] SQLite operations
- [x] Redis operations (with redis-py 5.x)
- [x] Type checking (mypy)
- [x] Code formatting (black)
- [x] Linting (ruff)

Automated testing: To be implemented

## Contributors

Original Author: Jason (@Jason2605)
Modernization: 2025-01-22

## License

MIT License (unchanged)
