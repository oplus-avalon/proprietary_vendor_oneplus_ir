#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils:../../../hardware/oplus/extract-utils-ext python3
#
# SPDX-FileCopyrightText: 2025 The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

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

blob_fixups: blob_fixups_user_type = {
    'product/app/ConsumerIRApp/ConsumerIRApp.apk': blob_fixup()
        .call(blob_fixup_coui_unpack_sources)
        .patch_dir('blob-patches/ConsumerIRApp')
        .call(blob_fixup_coui_material_capabilities)
        .call(blob_fixup_consumerir_sdk)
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
