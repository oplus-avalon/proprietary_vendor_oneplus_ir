#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils:../../../hardware/oplus/extract-utils-ext python3
#
# SPDX-FileCopyrightText: 2025 The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

import struct
from hashlib import sha256
from pathlib import Path

from extract_utils.fixups_blob import (
    blob_fixup,
    blob_fixups_user_type,
)
from extract_utils.main import (
    ExtractUtils,
    ExtractUtilsModule,
)
from extract_utils_oplus.consumerir import blob_fixup_consumerir_sdk
from extract_utils_oplus.coui_material import (
    blob_fixup_coui_material_capabilities,
    blob_fixup_coui_unpack_sources,
)


def arsc_entries(data, type_id, entry_id):
    """Return (type chunk, entry) offsets of a resource in every configuration."""
    found = []
    _, table_header_size, _ = struct.unpack_from('<HHI', data, 0)
    package = table_header_size
    while package < len(data):
        chunk_type, header_size, size = struct.unpack_from('<HHI', data, package)
        if chunk_type == 0x0200:  # RES_TABLE_PACKAGE_TYPE
            chunk = package + header_size
            while chunk < package + size:
                child_type, _, child_size = struct.unpack_from('<HHI', data, chunk)
                if child_type == 0x0201 and data[chunk + 8] == type_id:  # RES_TABLE_TYPE_TYPE
                    start = struct.unpack_from('<I', data, chunk + 16)[0]
                    for index, offset in arsc_offsets(data, chunk):
                        if index == entry_id:
                            found.append((chunk, chunk + start + offset))
                chunk += child_size
        package += size
    return found


def arsc_offsets(data, chunk):
    """Yield (entry index, byte offset from entriesStart) for a type chunk."""
    _, header_size, _ = struct.unpack_from('<HHI', data, chunk)
    flags, count = data[chunk + 9], struct.unpack_from('<I', data, chunk + 12)[0]
    offsets = chunk + header_size
    if flags & 0x01:  # FLAG_SPARSE
        for i in range(count):
            index, offset = struct.unpack_from('<HH', data, offsets + i * 4)
            yield index, offset * 4
    elif flags & 0x02:  # FLAG_OFFSET16
        for index in range(count):
            offset = struct.unpack_from('<H', data, offsets + index * 2)[0]
            if offset != 0xFFFF:
                yield index, offset * 4
    else:
        for index in range(count):
            offset = struct.unpack_from('<I', data, offsets + index * 4)[0]
            if offset != 0xFFFFFFFF:
                yield index, offset


def arsc_insert_style_item(data, chunk, entry, attr, value_type, value):
    """Insert an item into a style entry, moving every later entry along."""
    entry_size = struct.unpack_from('<H', data, entry)[0]
    count = struct.unpack_from('<I', data, entry + 12)[0]
    maps = entry + entry_size
    names = [struct.unpack_from('<I', data, maps + i * 12)[0] for i in range(count)]
    if attr in names:
        raise ValueError(f'Style already sets 0x{attr:08x}')
    position = maps + 12 * sum(name < attr for name in names)
    data[position:position] = struct.pack('<IHBBI', attr, 8, 0, value_type, value)
    struct.pack_into('<I', data, entry + 12, count + 1)

    _, header_size, size = struct.unpack_from('<HHI', data, chunk)
    flags, entry_count, start = data[chunk + 9], *struct.unpack_from('<II', data, chunk + 12)
    ours = entry - chunk - start
    if [offset for _, offset in arsc_offsets(data, chunk)].count(ours) != 1:
        raise ValueError('Style entry is shared')
    offsets = chunk + header_size
    for i in range(entry_count):
        if flags & 0x01:  # FLAG_SPARSE
            slot, fmt, scale, none = offsets + i * 4 + 2, '<H', 4, None
        elif flags & 0x02:  # FLAG_OFFSET16
            slot, fmt, scale, none = offsets + i * 2, '<H', 4, 0xFFFF
        else:
            slot, fmt, scale, none = offsets + i * 4, '<I', 1, 0xFFFFFFFF
        offset = struct.unpack_from(fmt, data, slot)[0]
        if offset != none and offset * scale > ours:
            struct.pack_into(fmt, data, slot, offset + 12 // scale)
    struct.pack_into('<I', data, chunk + 4, size + 12)

    struct.pack_into('<I', data, 4, struct.unpack_from('<I', data, 4)[0] + 12)
    _, table_header_size, _ = struct.unpack_from('<HHI', data, 0)
    package = table_header_size
    while package < len(data):
        _, _, size = struct.unpack_from('<HHI', data, package)
        if package < chunk < package + size:
            struct.pack_into('<I', data, package + 4, size + 12)
            return
        package += size
    raise ValueError('Type chunk outside any package')


def blob_fixup_consumerir_back_animation(ctx, file, file_path, *args, tmp_dir=None, **kwargs):
    """Use the system's predictive back animation.

    Animation.COUI.Activity sets its own activity close animations, so
    predictive back plays them while the gesture is held, which leaves the
    previous page half transparent and off to the side. Drop those two items
    from the style so it inherits the system defaults, and the system uses
    its own back animation.

    The animation also fills the space around the pages with the task
    background color, android:colorBackground. The theme inherits the platform
    light one, which force dark leaves near white, so set it to COUI's surface
    color: the page background in light mode, dark grey in dark mode, so the
    black pages stand out from it.
    """
    arsc = Path(tmp_dir) / 'resources.arsc'
    data = bytearray(arsc.read_bytes())

    drop = {0x010100BA, 0x010100BB}  # activityClose{Enter,Exit}Animation
    styles = arsc_entries(data, 0x13, 0x001D)  # style/Animation.COUI.Activity
    if not styles:
        raise ValueError('Animation.COUI.Activity not found')
    for _, entry in styles:
        entry_size, entry_flags = struct.unpack_from('<HH', data, entry)
        if not entry_flags & 0x0001:  # FLAG_COMPLEX
            raise ValueError('Animation.COUI.Activity is not a style')
        count = struct.unpack_from('<I', data, entry + 12)[0]
        maps = entry + entry_size
        items = [bytes(data[maps + i * 12:maps + i * 12 + 12]) for i in range(count)]
        keep = [i for i in items if struct.unpack_from('<I', i)[0] not in drop]
        if len(items) - len(keep) != len(drop):
            raise ValueError('Unexpected Animation.COUI.Activity items')
        data[maps:maps + count * 12] = b''.join(keep).ljust(count * 12, b'\0')
        struct.pack_into('<I', data, entry + 12, len(keep))

    themes = arsc_entries(data, 0x13, 0x048B)  # style/ThemeOverrideBase
    if len(themes) != 1:
        raise ValueError(f'Expected one ThemeOverrideBase, found {len(themes)}')
    chunk, entry = themes[0]
    # android:colorBackground = @color/coui_color_surface_with_card
    arsc_insert_style_item(data, chunk, entry, 0x01010031, 0x01, 0x7F0604AD)
    arsc.write_bytes(data)


def blob_fixup_consumerir_camera_placeholder(ctx, file, file_path, *args, tmp_dir=None, **kwargs):
    """Show a neutral grey placeholder instead of a brown one until the camera starts."""
    # drawable/interim; apktool 3 keeps raw resources under unknown/
    paths = [Path(tmp_dir) / prefix / 'res/cV.png' for prefix in ('', 'unknown')]
    image = next((path for path in paths if path.exists()), None)
    if image is None:
        raise ValueError('ConsumerIR camera placeholder not found')
    digest = sha256(image.read_bytes()).hexdigest()
    if digest != '644ac25c38b1bcb817f388d9d8d201720c594d1e94bdae88a4058d3e9b4a00b4':
        raise ValueError('Unknown ConsumerIR camera placeholder; review drawable/interim')
    image.write_bytes((Path(ctx.module_dir) / 'blob-patches/ConsumerIRApp/interim.png').read_bytes())


blob_fixups: blob_fixups_user_type = {
    'product/app/ConsumerIRApp/ConsumerIRApp.apk': blob_fixup()
        .call(blob_fixup_coui_unpack_sources)
        .patch_dir('blob-patches/ConsumerIRApp')
        .call(blob_fixup_coui_material_capabilities)
        .call(blob_fixup_consumerir_sdk)
        .call(blob_fixup_consumerir_back_animation)
        .call(blob_fixup_consumerir_camera_placeholder)
        .apktool_pack()
        .stripzip(),
}  # fmt: skip

module = ExtractUtilsModule(
    'ir',
    'oneplus',
    blob_fixups=blob_fixups,
    device_rel_path='vendor/oneplus/ir',
)

if __name__ == '__main__':
    utils = ExtractUtils.device(module)
    utils.run()
