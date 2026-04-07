// SPDX-License-Identifier: GPL-2.0+
/*
 * EFI Security Architecture Protocol implementation
 *
 * Implements EFI_SECURITY_ARCH_PROTOCOL and EFI_SECURITY2_ARCH_PROTOCOL
 * as defined in the UEFI Platform Initialization (PI) specification.
 *
 * These protocols allow EFI applications (such as systemd-stub in Unified
 * Kernel Images) to temporarily override secure boot authentication for
 * embedded payloads that were already verified as part of a signed PE binary.
 */

#define LOG_CATEGORY LOGC_EFI

#include <efi_loader.h>
#include <log.h>

const efi_guid_t efi_guid_security_arch_protocol =
	EFI_SECURITY_ARCH_PROTOCOL_GUID;
const efi_guid_t efi_guid_security2_arch_protocol =
	EFI_SECURITY2_ARCH_PROTOCOL_GUID;

static efi_status_t EFIAPI
default_file_auth_state(const struct efi_security_arch_protocol *this,
			u32 authentication_status,
			const struct efi_device_path *file)
{
	return EFI_SUCCESS;
}

static efi_status_t EFIAPI
default_file_authentication(const struct efi_security2_arch_protocol *this,
			    const struct efi_device_path *device_path,
			    void *file_buffer, efi_uintn_t file_size,
			    bool boot_policy)
{
	if (efi_image_authenticate(file_buffer, file_size))
		return EFI_SUCCESS;

	return EFI_SECURITY_VIOLATION;
}

static struct efi_security_arch_protocol efi_security_arch = {
	.file_authentication_state = default_file_auth_state,
};

static struct efi_security2_arch_protocol efi_security2_arch = {
	.file_authentication = default_file_authentication,
};

/**
 * efi_security_check_image() - authenticate image via Security2 protocol
 *
 * Calls the currently installed FileAuthentication callback on the
 * EFI_SECURITY2_ARCH_PROTOCOL instance. This may be the default handler
 * (which delegates to efi_image_authenticate()) or a custom override
 * installed by an EFI application such as systemd-stub.
 *
 * @file_path:		device path of the image being loaded
 * @file_buffer:	pointer to the image data
 * @file_size:		size of the image data
 * @boot_policy:	true if image is being loaded as a boot option
 * Return:		EFI_SUCCESS if authenticated, error code otherwise
 */
efi_status_t efi_security_check_image(const struct efi_device_path *file_path,
				      void *file_buffer, efi_uintn_t file_size,
				      bool boot_policy)
{
	return efi_security2_arch.file_authentication(&efi_security2_arch,
						      file_path, file_buffer,
						      file_size, boot_policy);
}

/**
 * efi_security_arch_register() - install Security Architecture Protocols
 *
 * Installs both EFI_SECURITY_ARCH_PROTOCOL and EFI_SECURITY2_ARCH_PROTOCOL
 * on the root handle during EFI subsystem initialization.
 *
 * Return:	status code
 */
efi_status_t efi_security_arch_register(void)
{
	efi_status_t ret;

	ret = efi_add_protocol(efi_root, &efi_guid_security_arch_protocol,
			       (void *)&efi_security_arch);
	if (ret != EFI_SUCCESS) {
		log_err("Cannot install EFI_SECURITY_ARCH_PROTOCOL\n");
		return ret;
	}

	ret = efi_add_protocol(efi_root, &efi_guid_security2_arch_protocol,
			       (void *)&efi_security2_arch);
	if (ret != EFI_SUCCESS)
		log_err("Cannot install EFI_SECURITY2_ARCH_PROTOCOL\n");

	return ret;
}
