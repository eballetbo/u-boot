// SPDX-License-Identifier: GPL-2.0+
/*
 * efi_selftest_security_arch
 *
 * Test the EFI Security Architecture Protocols.
 *
 * Verifies that EFI_SECURITY_ARCH_PROTOCOL and EFI_SECURITY2_ARCH_PROTOCOL
 * can be located, and that the override mechanism works -- this is the same
 * pattern used by systemd-stub to temporarily bypass secure boot for
 * embedded UKI payloads.
 */

#include <efi_selftest.h>

static struct efi_boot_services *boottime;

static efi_guid_t security_guid = EFI_SECURITY_ARCH_PROTOCOL_GUID;
static efi_guid_t security2_guid = EFI_SECURITY2_ARCH_PROTOCOL_GUID;

static int setup(const efi_handle_t handle,
		 const struct efi_system_table *systable)
{
	boottime = systable->boottime;
	return EFI_ST_SUCCESS;
}

/*
 * Custom Security2 hook that always succeeds -- mimics what systemd-stub
 * installs for its embedded kernel payload.
 */
static efi_status_t EFIAPI
permissive_file_authentication(const struct efi_security2_arch_protocol *this,
			       const struct efi_device_path *device_path,
			       void *file_buffer, efi_uintn_t file_size,
			       bool boot_policy)
{
	return EFI_SUCCESS;
}

static int execute(void)
{
	struct efi_security_arch_protocol *security = NULL;
	struct efi_security2_arch_protocol *security2 = NULL;
	efi_security2_file_authentication original_hook;
	efi_status_t ret;

	/* Locate Security Architecture Protocol */
	ret = boottime->locate_protocol(&security_guid, NULL,
					(void **)&security);
	if (ret != EFI_SUCCESS) {
		efi_st_error("Could not locate EFI_SECURITY_ARCH_PROTOCOL\n");
		return EFI_ST_FAILURE;
	}

	if (!security->file_authentication_state) {
		efi_st_error("FileAuthenticationState callback is NULL\n");
		return EFI_ST_FAILURE;
	}

	/* Locate Security2 Architecture Protocol */
	ret = boottime->locate_protocol(&security2_guid, NULL,
					(void **)&security2);
	if (ret != EFI_SUCCESS) {
		efi_st_error("Could not locate EFI_SECURITY2_ARCH_PROTOCOL\n");
		return EFI_ST_FAILURE;
	}

	if (!security2->file_authentication) {
		efi_st_error("FileAuthentication callback is NULL\n");
		return EFI_ST_FAILURE;
	}

	/*
	 * Test override mechanism: save original, install permissive hook,
	 * verify it was installed, then restore original.
	 */
	original_hook = security2->file_authentication;

	security2->file_authentication = permissive_file_authentication;

	if (security2->file_authentication != permissive_file_authentication) {
		efi_st_error("Failed to override FileAuthentication\n");
		return EFI_ST_FAILURE;
	}

	/* Call the overridden hook directly to verify it works */
	ret = security2->file_authentication(security2, NULL, NULL, 0, false);
	if (ret != EFI_SUCCESS) {
		efi_st_error("Permissive hook did not return EFI_SUCCESS\n");
		security2->file_authentication = original_hook;
		return EFI_ST_FAILURE;
	}

	/* Restore original handler */
	security2->file_authentication = original_hook;

	if (security2->file_authentication != original_hook) {
		efi_st_error("Failed to restore FileAuthentication\n");
		return EFI_ST_FAILURE;
	}

	return EFI_ST_SUCCESS;
}

EFI_UNIT_TEST(security_arch) = {
	.name = "security architecture protocols",
	.phase = EFI_EXECUTE_BEFORE_BOOTTIME_EXIT,
	.setup = setup,
	.execute = execute,
};
