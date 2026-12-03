"""Verified upstream CodeQL/tool archives for the supported Linux architectures."""

from .languages import TOOLS

BUNDLES = {
    "arm64": (
        "codeql-bundle-linux-arm64.tar.gz",
        "6f6d9d761cb558f0506acee422ea8f7e38e83d8c1010ad6e676e3bcd56471cca",
    ),
    "amd64": (
        "codeql-bundle-linux64.tar.gz",
        "a5f205466b976ea9b345957fc133eeea9021e71aeffc99243ec7b9e99b1d6ed5",
    ),
}
AMD64_TOOLS = {
    "kotlin": TOOLS["kotlin"],
    "rust": (
        "rust-1.100.0-x86_64-unknown-linux-gnu.tar.xz",
        "sha256",
        "98ee6bec240e1cfe944f17e7092412dc5ef6e008484bb668c6936d35a7d15acd",
    ),
    "javascript": (
        "node-v22.23.3-linux-x64.tar.xz",
        "sha256",
        "df450af89261115ef9f9e3830c3eeb2cc9213b63c720b1af623cb5dcbe2e02de",
    ),
    "go": (
        "go1.27.4.linux-amd64.tar.gz",
        "sha256",
        "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840",
    ),
    "csharp": (
        "dotnet-sdk-8.0.428-linux-x64.tar.gz",
        "sha512",
        "33212bb99a2bf003973d41106c7e8fe94208a12958ff601d4a476be379403c85a7dc9183a6ec64dfb44ded7102965be09f35add1758e68e9251bae7891d7b7bf",
    ),
}


def tools_for(architecture):
    if architecture not in BUNDLES:
        raise ValueError("Unsupported CodeQL architecture")
    return TOOLS if architecture == "arm64" else AMD64_TOOLS
