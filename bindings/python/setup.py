"""Setuptools shim for platform-tagged wheels.

The package is pure Python (``ctypes`` + stdlib), but a platform wheel
bundles the compiled ``liblimnifs`` shared library under
``limnifs/_native/``. Marking the distribution as non-pure makes
``bdist_wheel`` emit a platform tag (``py3-none-<platform>``) instead of
``py3-none-any``, so pip only installs a wheel whose bundled library
matches the host platform.
"""

from setuptools import Distribution, setup

try:
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # setuptools < 70.1
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel


class BinaryDistribution(Distribution):
    """Distribution carrying a platform-specific bundled shared library."""

    def has_ext_modules(self):
        return True


class bdist_wheel(_bdist_wheel):
    """Emit ``py3-none-<platform>`` tags for the ctypes package."""

    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        _python, _abi, plat = super().get_tag()
        return "py3", "none", plat


setup(
    distclass=BinaryDistribution,
    cmdclass={"bdist_wheel": bdist_wheel},
)
