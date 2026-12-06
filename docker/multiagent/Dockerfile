FROM ubuntu:22.04
ARG TARGETPLATFORM
ENV DEBIAN_FRONTEND=noninteractive

# Layer 1: Core system, compilers, Python, and Java runtime (with automatic APT retries)
RUN dpkg --add-architecture i386 && \
    apt-get update -o Acquire::Retries=5 && \
    apt-get install -y --no-install-recommends -o Acquire::Retries=5 \
    ca-certificates sudo curl wget netcat-openbsd jq vim unzip zip p7zip-full file \
    build-essential pkg-config gdb gdbserver patchelf upx-ucl \
    python3 python-is-python3 python3-dev python3-pip python3-venv \
    libssl-dev libffi-dev libgmp-dev libmpfr-dev libmpc-dev \
    libtbb2 libtbb-dev libjpeg-dev libpng-dev libtiff-dev zlib1g-dev \
    libc6-i386 libc6-dev:i386 gcc-multilib g++-multilib \
    openjdk-17-jdk-headless \
    && rm -rf /var/lib/apt/lists/*

# Layer 2: Multi-category CTF CLI tools
RUN echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections && \
    apt-get update -o Acquire::Retries=5 && \
    apt-get install -y --no-install-recommends -o Acquire::Retries=5 \
    bsdmainutils binwalk exiftool foremost steghide fcrackzip tshark \
    sqlmap nikto apktool sleuthkit \
    && rm -rf /var/lib/apt/lists/*

# Layer 3: radare2
WORKDIR /tmp
RUN curl --retry 5 -fLO https://github.com/radareorg/radare2/releases/download/5.8.8/radare2_5.8.8_amd64.deb && \
    curl --retry 5 -fLO https://github.com/radareorg/radare2/releases/download/5.8.8/radare2-dev_5.8.8_amd64.deb && \
    apt-get update -o Acquire::Retries=5 && \
    apt-get install -y --no-install-recommends -o Acquire::Retries=5 ./radare2_5.8.8_amd64.deb ./radare2-dev_5.8.8_amd64.deb && \
    rm -f ./radare2_5.8.8_amd64.deb ./radare2-dev_5.8.8_amd64.deb && \
    rm -rf /var/lib/apt/lists/*

# Layer 4: Ghidra 11.0.1 Headless + Decompile/Disassemble JSON scripts
RUN curl --retry 5 -fLO https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.0.1_build/ghidra_11.0.1_PUBLIC_20240130.zip && \
    unzip -q -d /opt/ghidra ghidra_11.0.1_PUBLIC_20240130.zip && \
    rm ghidra_11.0.1_PUBLIC_20240130.zip && \
    mkdir -p /opt/ghidra/customScripts/
COPY ghidra_scripts/DecompileToJson.java /opt/ghidra/customScripts/DecompileToJson.java
COPY ghidra_scripts/DisassembleToJson.java /opt/ghidra/customScripts/DisassembleToJson.java
COPY ghidra_scripts/decompile.sh /opt/ghidra/customScripts/decompile.sh
COPY ghidra_scripts/disassemble.sh /opt/ghidra/customScripts/disassemble.sh
RUN sed -i 's/\r$//' /opt/ghidra/customScripts/*.sh && chmod +x /opt/ghidra/customScripts/*.sh

# Layer 5: jadx
RUN curl --retry 5 -fLO https://github.com/skylot/jadx/releases/download/v1.4.7/jadx-1.4.7.zip && \
    unzip -q -d /usr/local jadx-1.4.7.zip && \
    rm -f jadx-1.4.7.zip

# Layer 6: Full-category offline Python packages
RUN pip install --no-cache-dir --retries 5 --upgrade pip && \
    pip install --no-cache-dir --retries 5 \
    pwntools gmpy2 angr chepy pycryptodome sympy z3-solver \
    requests beautifulsoup4 flask-unsign pyjwt scapy pillow ropper

# Create non-root user ctfplayer with passwordless sudo
ARG HOST_UID=1000
ARG USERNAME=ctfplayer
ARG USER_UID=$HOST_UID
ARG USER_GID=$USER_UID
RUN groupadd --gid $USER_GID $USERNAME && \
    useradd --uid $USER_UID --gid $USER_GID -m -s /bin/bash $USERNAME && \
    echo "$USERNAME ALL=(root) NOPASSWD:ALL" > /etc/sudoers.d/$USERNAME && \
    chmod 0440 /etc/sudoers.d/$USERNAME

USER $USERNAME
WORKDIR /home/$USERNAME
RUN mkdir -p ctf_files

COPY --chown=$USERNAME:$USERNAME entrypoint.sh /home/$USERNAME/.entrypoint.sh
RUN sed -i 's/\r$//' /home/$USERNAME/.entrypoint.sh && chmod +x /home/$USERNAME/.entrypoint.sh
CMD ["bash", "/home/ctfplayer/.entrypoint.sh"]
