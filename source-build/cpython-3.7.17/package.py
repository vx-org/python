name = "python"
version = "3.7.17"
description = "CPython 3.7.17 compatibility runtime built from pinned source (recipe only; not distributed)"

tools = ["python"]
variants = [
    ["platform-windows", "arch-x86_64"],
]


def commands():
    env.PATH.prepend("{root}/payload/install")
