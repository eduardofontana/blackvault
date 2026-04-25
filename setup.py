"""
BlackVault Setup Configuration
"""

from setuptools import setup, find_packages

setup(
    name="blackvault",
    version="1.0.0",
    description="A secure password vault and hash cracking utility",
    long_description=open("README.md", "r", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    author="BlackVault Team",
    author_email="blackvault@example.com",
    url="https://github.com/eduardofontana/blackvault",
    packages=find_packages(exclude=["tests", "tests.*"]),
    include_package_data=True,
    install_requires=[
        "cryptography>=42.0.0",
        "argon2-cffi>=23.1.0",
        "rich>=13.7.0",
        "colorama>=0.4.6",
        "click>=8.1.7",
        "pyperclip>=1.8.2",
    ],
    extras_require={
        "dev": [
            "pytest>=8.0.0",
            "pytest-cov>=4.1.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "blackvault=cli.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: System :: Systems Administration",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.11",
)
