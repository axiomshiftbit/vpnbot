#!/bin/sh
# Build Alpine's stable port with its original patches, package layout and checks.
# Only the upstream release and its verified archive checksum change
# (xl2tpd also gets one fix that upstream has not released yet).
set -eu
name=$1
version=$2
case "$name/$version" in
    freeunit/1.37.4)
        port=community/freeunit
        checksum=331471b6cbbff602e349d59cb77565a814e0e74fb9fed71327c43192b06b2f26d6edce541f1a2dee4f27f2e31fe33a073e2d655e9519aa9e2bc5a71008ce2c50
        set -- freeunit freeunit-php85 ;;
    xl2tpd/1.3.21)
        port=main/xl2tpd
        checksum=f77fec98fd06aa98bfae0af1dc179023bbf95fde5c81f5219d3b76976a86a66dfcee40c8f2bf0718ded70b871c4c5616ae9b941d0c801888bed1109008a154f5
        set -- xl2tpd ;;
    *) echo 'Missing reviewed Alpine backport' >&2; exit 1 ;;
esac
ref=9d880e4d52b41141cc81ecd3e4ad39d7eb607923
apk add --no-cache alpine-sdk curl
sh /build-tools/download-file.sh "https://codeload.github.com/alpinelinux/aports/tar.gz/$ref" /tmp/aports.tar.gz
echo 'e5cc833c2276ed8c4ae8b21cc63d0cfef50139b02d011421ee5b8c8d38c52eed  /tmp/aports.tar.gz' | sha256sum -c -
mkdir -p /work /out
tar xzf /tmp/aports.tar.gz -C /work --strip-components=1 "aports-$ref/$port"
cd "/work/$port"
old=$(sed -n 's/^pkgver=//p' APKBUILD)
sed -i -e "s/^pkgver=.*/pkgver=$version/" -e "s/^pkgrel=.*/pkgrel=0/" \
    -e "s|^[0-9a-f]\{128\}  $name-$old.tar.gz$|$checksum  $name-$version.tar.gz|" APKBUILD
grep -Fxq "$checksum  $name-$version.tar.gz" APKBUILD
if [ "$name" = freeunit ]; then
    # The PHP 8.4 and 8.5 embed libraries share a SONAME. Loading both adapters
    # in the same Unit discovery process can bind php85 to the older library.
    # Build and test the one PHP adapter shipped by this image.
    sed -i -e '/^\s*\.\/configure php --module=php\$_phpver[34] /d' \
        -e 's/php\$_phpver[34]-\(dev\|embed\|opcache\)//g' \
        -e 's/php\$_phpver3 php\$_phpver4 //g' APKBUILD
fi
if [ "$name" = xl2tpd ]; then
    cp /build-tools/xl2tpd-short-packet.patch .
    cat >> APKBUILD <<EOF
source="\$source xl2tpd-short-packet.patch"
sha512sums="\$sha512sums
$(sha512sum xl2tpd-short-packet.patch)"
EOF
fi
adduser -D -G abuild build
chown -R build:abuild /work /home/build
# The throwaway signing identity lives on the tmpfs mounted by the Dockerfile.
apk update
su build -c 'abuild-keygen -an >/dev/null 2>&1'
# abuild 3.18 (Alpine 3.25) keeps keys and packages under XDG paths.
keys=/home/build/.config/abuild
ls "$keys"/*.pub >/dev/null
cp "$keys"/*.pub /etc/apk/keys/
su build -c 'REPODEST=/home/build/packages abuild -r'
for package do
    cp "/home/build/packages/${port%/*}/$(apk --print-arch)/$package-$version-r0.apk" /out/
done
cp "$keys"/*.pub /out/
