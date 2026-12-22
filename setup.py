from setuptools import setup

setup(
    name="sonic-topovalid",
    version="1.0.0",
    description="SONiC topology assurance (topovalid)",
    license="Apache 2.0",
    author="SONiC Team",
    url="https://github.com/sonic-net/sonic-topovalid",
    packages=["topovalid", "topovalid.engines"],
    install_requires=["sonic-py-common"],
    entry_points={"console_scripts": ["topovalid = topovalid.daemons:main"]},
    setup_requires=["pytest-runner", "wheel"],
    tests_require=["pytest"],
    test_suite="tests",
    classifiers=[
        "Intended Audience :: Developers",
        "License :: OSI Approved :: Apache Software License",
        "Programming Language :: Python :: 3",
    ],
)
