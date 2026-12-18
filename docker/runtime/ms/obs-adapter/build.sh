#!/usr/bin/env bash
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements. See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership. The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License. You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail
recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(cd -- "${1:?Usage: build.sh <work directory> <output JAR>}" && pwd)
output=${2:?Usage: build.sh <work directory> <output JAR>}
revision=bbe00fcbdfa79bcee7139cb28c2c609e58290115
expected=93799f5c125d6fad54243c6c861c5f7051f46baadc5290906e425ac3d5de3840
archive="$work/obsa-hdfs.tar.gz"
if [[ ! -f "$archive" ]]; then
    curl --fail --silent --show-error --location --retry 2 --max-time 90 \
        --proto '=https' --proto-redir '=https' \
        "https://codeload.github.com/huaweicloud/obsa-hdfs/tar.gz/$revision" -o "$archive.part"
    mv "$archive.part" "$archive"
fi
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$archive")
else
    actual=$(shasum -a 256 "$archive")
fi
if [[ "${actual%% *}" != "$expected" ]]; then
    echo 'Huawei OBS source archive does not match the pinned SHA-256' >&2
    exit 1
fi

build=$(mktemp -d "$work/build.XXXXXX")
trap 'rm -r -- "$build"' EXIT
adapter="obsa-hdfs-$revision/hadoop-huaweicloud"
tar -xzf "$archive" -C "$build" "$adapter/src/main" "obsa-hdfs-$revision/LICENSE"
patch -d "$build/$adapter" -p1 -F 0 --batch --forward < "$recipe/runtime-classpath.patch"
cp "$recipe/pom.xml" "$build/$adapter/pom.xml"
mkdir -p "$build/$adapter/src/main/resources/META-INF"
cp "$build/obsa-hdfs-$revision/LICENSE" "$build/$adapter/src/main/resources/META-INF/LICENSE-OBSA"
maven_args=(-B -C --no-transfer-progress "-Dmaven.repo.local=$work/m2")
if [[ ${DORIS_OBS_MAVEN_OFFLINE:-0} == 1 ]]; then
    maven_args+=(-o)
fi
mvn "${maven_args[@]}" -f "$build/$adapter/pom.xml" package
cp "$build/$adapter/target/hadoop-huaweicloud-3.1.1-hw-46-doris-jackson.jar" "$output"
