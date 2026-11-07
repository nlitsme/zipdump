"""Package the supplied zipdump command and its transports."""

from setuptools import setup


setup(
    name="zipdump",
    version="0.5",
    url="https://github.com/nlitsme/zipdump",
    author="Willem Hengeveld",
    author_email="itsme@xs4all.nl",
    description="Analyze local or remote ZIP files and edit archive paths",
    long_description=(
        "List or extract remote ZIP entries using HTTP byte ranges; inspect "
        "PKZIP headers and add disk files with source-to-destination "
        "path edits."
    ),
    classifiers=[
        "Environment :: Console",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Topic :: Utilities",
    ],
    entry_points={"console_scripts": ["zipdump=zipdump:main"]},
    py_modules=[
        "urlstream",
        "urlstream3",
        "zipdump",
    ],
    extras_require={"http": ["urllib3>=1.26"], "test": ["crcmod"]},
    python_requires=">=3.7",
    license="MIT",
    keywords="pkzip remote network",
    zip_safe=False,
)
