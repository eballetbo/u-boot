# SPDX-License-Identifier:      GPL-2.0+
# Copyright (c) 2026
#
# U-Boot UEFI: Security Architecture Protocol Test

"""
This test verifies that EFI_SECURITY_ARCH_PROTOCOL and
EFI_SECURITY2_ARCH_PROTOCOL are installed and discoverable.
"""

import pytest


@pytest.mark.boardspec('sandbox')
@pytest.mark.buildconfigspec('efi_security_arch_protocol')
@pytest.mark.buildconfigspec('cmd_efidebug')
@pytest.mark.slow
class TestEfiSecurityArch(object):
    def test_efi_security_protocols_installed(self, ubman):
        """
        Test that Security Architecture Protocols are visible on root handle.
        """
        ubman.restart_uboot()
        output = ubman.run_command('efidebug dh')
        # EFI_SECURITY_ARCH_PROTOCOL_GUID
        assert 'a46423e3-4617-49f1-b9ff-d1bfa9115839' in ''.join(output).lower() \
            or 'Security' in ''.join(output)
        # EFI_SECURITY2_ARCH_PROTOCOL_GUID
        assert '94ab2f58-1438-4ef1-9152-18941a3a0e68' in ''.join(output).lower() \
            or 'Security2' in ''.join(output)

    def test_efi_security_signed_image_with_protocol(self, ubman, efi_boot_env):
        """
        Regression: signed images still authenticate when the security
        architecture protocols are installed and route the authentication.
        """
        ubman.restart_uboot()
        disk_img = efi_boot_env
        output = ubman.run_command_list([
            'host bind 0 %s' % disk_img,
            'fatload host 0:1 4000000 db.auth',
            'setenv -e -nv -bs -rt -at -i 4000000:$filesize db',
            'fatload host 0:1 4000000 KEK.auth',
            'setenv -e -nv -bs -rt -at -i 4000000:$filesize KEK',
            'fatload host 0:1 4000000 PK.auth',
            'setenv -e -nv -bs -rt -at -i 4000000:$filesize PK'])
        assert 'Failed to set EFI variable' not in ''.join(output)
        output = ubman.run_command_list([
            'efidebug boot add -b 1 HELLO host 0:1 /helloworld.efi.signed -s ""',
            'efidebug boot order 1',
            'bootefi bootmgr'])
        assert 'Hello, world!' in ''.join(output)

    def test_efi_security_unsigned_image_rejected(self, ubman, efi_boot_env):
        """
        Regression: unsigned images are still rejected under secure boot
        when the security architecture protocols are installed.
        """
        ubman.restart_uboot()
        disk_img = efi_boot_env
        output = ubman.run_command_list([
            'host bind 0 %s' % disk_img,
            'fatload host 0:1 4000000 KEK.auth',
            'setenv -e -nv -bs -rt -at -i 4000000:$filesize KEK',
            'fatload host 0:1 4000000 PK.auth',
            'setenv -e -nv -bs -rt -at -i 4000000:$filesize PK'])
        assert 'Failed to set EFI variable' not in ''.join(output)
        output = ubman.run_command_list([
            'efidebug boot add -b 1 HELLO host 0:1 /helloworld.efi -s ""',
            'efidebug boot order 1',
            'efidebug test bootmgr'])
        assert '\'HELLO\' failed' in ''.join(output)
        assert 'efi_bootmgr_load() returned: 26' in ''.join(output)
