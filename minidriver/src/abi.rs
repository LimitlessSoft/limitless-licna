//! The structures Windows and a card driver exchange. The order and sizes of the
//! fields are Windows' own rules; a test compares them with the places the
//! original driver reads and writes.
#![allow(non_camel_case_types)]

use std::ffi::c_void;

pub type D = u32;
pub type Bytes = *mut u8;
/// Text in 16-bit characters, ending with a zero.
pub type Wide = *const u16;
/// Text in bytes, ending with a zero.
pub type Text = *const u8;
pub type C = *mut CardData;

pub type Alloc = unsafe extern "system" fn(usize) -> *mut c_void;
pub type Realloc = unsafe extern "system" fn(*mut c_void, usize) -> *mut c_void;
pub type Free = unsafe extern "system" fn(*mut c_void);
pub type Pad = unsafe extern "system" fn(*mut SigningInfo, D, *mut D, *mut Bytes) -> D;
pub type Unpad = unsafe extern "system" fn(*mut DecryptInfo, *mut D, *mut Bytes) -> D;

pub type DeleteContext = unsafe extern "system" fn(C) -> D;
pub type QueryCapabilities = unsafe extern "system" fn(C, *mut Capabilities) -> D;
pub type DeleteContainer = unsafe extern "system" fn(C, u8, D) -> D;
pub type CreateContainer = unsafe extern "system" fn(C, u8, D, D, D, Bytes) -> D;
pub type GetContainerInfo = unsafe extern "system" fn(C, u8, D, *mut ContainerInfo) -> D;
pub type AuthenticatePin = unsafe extern "system" fn(C, Wide, Bytes, D, *mut D) -> D;
pub type GetChallenge = unsafe extern "system" fn(C, *mut Bytes, *mut D) -> D;
pub type AuthenticateChallenge = unsafe extern "system" fn(C, Bytes, D, *mut D) -> D;
pub type UnblockPin = unsafe extern "system" fn(C, Wide, Bytes, D, Bytes, D, D, D) -> D;
pub type ChangeAuthenticator = unsafe extern "system" fn(C, Wide, Bytes, D, Bytes, D, D, D, *mut D) -> D;
pub type Deauthenticate = unsafe extern "system" fn(C, Wide, D) -> D;
pub type CreateDirectory = unsafe extern "system" fn(C, Text, D) -> D;
pub type DeleteDirectory = unsafe extern "system" fn(C, Text) -> D;
pub type CreateFile = unsafe extern "system" fn(C, Text, Text, D, D) -> D;
pub type ReadFile = unsafe extern "system" fn(C, Text, Text, D, *mut Bytes, *mut D) -> D;
pub type WriteFile = unsafe extern "system" fn(C, Text, Text, D, Bytes, D) -> D;
pub type DeleteFile = unsafe extern "system" fn(C, Text, Text, D) -> D;
pub type EnumFiles = unsafe extern "system" fn(C, Text, *mut Bytes, *mut D, D) -> D;
pub type GetFileInfo = unsafe extern "system" fn(C, Text, Text, *mut FileInfo) -> D;
pub type QueryFreeSpace = unsafe extern "system" fn(C, D, *mut FreeSpace) -> D;
pub type QueryKeySizes = unsafe extern "system" fn(C, D, D, *mut KeySizes) -> D;
pub type SignData = unsafe extern "system" fn(C, *mut SigningInfo) -> D;
pub type RsaDecrypt = unsafe extern "system" fn(C, *mut DecryptInfo) -> D;
pub type ConstructAgreement = unsafe extern "system" fn(C, *mut AgreementInfo) -> D;
pub type DeriveKey = unsafe extern "system" fn(C, *mut DeriveInfo) -> D;
pub type DestroyAgreement = unsafe extern "system" fn(C, u8, D) -> D;
pub type GetChallengeEx = unsafe extern "system" fn(C, D, *mut Bytes, *mut D, D) -> D;
pub type AuthenticateEx = unsafe extern "system" fn(C, D, D, Bytes, D, *mut Bytes, *mut D, *mut D) -> D;
pub type ChangeAuthenticatorEx = unsafe extern "system" fn(C, D, D, Bytes, D, D, Bytes, D, D, *mut D) -> D;
pub type DeauthenticateEx = unsafe extern "system" fn(C, D, D) -> D;
pub type GetContainerProperty = unsafe extern "system" fn(C, u8, Wide, Bytes, D, *mut D, D) -> D;
pub type SetContainerProperty = unsafe extern "system" fn(C, u8, Wide, Bytes, D, D) -> D;
pub type GetProperty = unsafe extern "system" fn(C, Wide, Bytes, D, *mut D, D) -> D;
pub type SetProperty = unsafe extern "system" fn(C, Wide, Bytes, D, D) -> D;
pub type ImportSessionKeyMd = unsafe extern "system" fn(C, Wide, Wide, *mut usize, Bytes, D) -> D;
pub type EncryptDataMd = unsafe extern "system" fn(C, usize, Wide, Bytes, D, D, *mut *mut c_void, *mut D) -> D;
pub type ImportSessionKey = unsafe extern "system" fn(C, u8, *mut c_void, Wide, Wide, *mut usize, Bytes, D, D) -> D;
pub type GetSharedKeyHandle = unsafe extern "system" fn(C, Bytes, D, *mut Bytes, *mut D, *mut usize) -> D;
pub type GetAlgorithmProperty = unsafe extern "system" fn(C, Wide, Wide, Bytes, D, *mut D, D) -> D;
pub type GetKeyProperty = unsafe extern "system" fn(C, usize, Wide, Bytes, D, *mut D, D) -> D;
pub type SetKeyProperty = unsafe extern "system" fn(C, usize, Wide, Bytes, D, D) -> D;
pub type DestroyKey = unsafe extern "system" fn(C, usize) -> D;
pub type ProcessEncryptedData = unsafe extern "system" fn(C, usize, Wide, *mut c_void, D, Bytes, D, *mut D, D) -> D;
pub type CreateContainerEx = unsafe extern "system" fn(C, u8, D, D, D, Bytes, D) -> D;

/// What Windows hands to `CardAcquireContext`, and gets back filled in.
#[repr(C)]
pub struct CardData {
    pub version: D,
    pub atr: *const u8,
    pub atr_len: D,
    pub card_name: Wide,
    pub alloc: Option<Alloc>,
    pub realloc: Option<Realloc>,
    pub free: Option<Free>,
    pub cache_add: *mut c_void,
    pub cache_lookup: *mut c_void,
    pub cache_delete: *mut c_void,
    pub cache_context: *mut c_void,
    pub pad: Option<Pad>,
    pub card_context: usize,
    pub card: usize,
    /// The driver's own place to keep things.
    pub own: *mut c_void,

    pub delete_context: Option<DeleteContext>,
    pub query_capabilities: Option<QueryCapabilities>,
    pub delete_container: Option<DeleteContainer>,
    pub create_container: Option<CreateContainer>,
    pub get_container_info: Option<GetContainerInfo>,
    pub authenticate_pin: Option<AuthenticatePin>,
    pub get_challenge: Option<GetChallenge>,
    pub authenticate_challenge: Option<AuthenticateChallenge>,
    pub unblock_pin: Option<UnblockPin>,
    pub change_authenticator: Option<ChangeAuthenticator>,
    pub deauthenticate: Option<Deauthenticate>,
    pub create_directory: Option<CreateDirectory>,
    pub delete_directory: Option<DeleteDirectory>,
    pub unused_3: *mut c_void,
    pub unused_4: *mut c_void,
    pub create_file: Option<CreateFile>,
    pub read_file: Option<ReadFile>,
    pub write_file: Option<WriteFile>,
    pub delete_file: Option<DeleteFile>,
    pub enum_files: Option<EnumFiles>,
    pub get_file_info: Option<GetFileInfo>,
    pub query_free_space: Option<QueryFreeSpace>,
    pub query_key_sizes: Option<QueryKeySizes>,
    pub sign_data: Option<SignData>,
    pub rsa_decrypt: Option<RsaDecrypt>,
    pub construct_agreement: Option<ConstructAgreement>,

    // Only there from version 5 on.
    pub derive_key: Option<DeriveKey>,
    pub destroy_agreement: Option<DestroyAgreement>,
    pub get_agreement: *mut c_void,

    // Only there from version 6 on.
    pub get_challenge_ex: Option<GetChallengeEx>,
    pub authenticate_ex: Option<AuthenticateEx>,
    pub change_authenticator_ex: Option<ChangeAuthenticatorEx>,
    pub deauthenticate_ex: Option<DeauthenticateEx>,
    pub get_container_property: Option<GetContainerProperty>,
    pub set_container_property: Option<SetContainerProperty>,
    pub get_property: Option<GetProperty>,
    pub set_property: Option<SetProperty>,

    // Only there in version 7.
    pub unpad: Option<Unpad>,
    pub import_session_key_md: Option<ImportSessionKeyMd>,
    pub encrypt_data_md: Option<EncryptDataMd>,
    pub import_session_key: Option<ImportSessionKey>,
    pub get_shared_key_handle: Option<GetSharedKeyHandle>,
    pub get_algorithm_property: Option<GetAlgorithmProperty>,
    pub get_key_property: Option<GetKeyProperty>,
    pub set_key_property: Option<SetKeyProperty>,
    pub destroy_key: Option<DestroyKey>,
    pub process_encrypted_data: Option<ProcessEncryptedData>,
    pub create_container_ex: Option<CreateContainerEx>,
}

#[repr(C)]
pub struct Capabilities {
    pub version: D,
    pub compresses_certificates: D,
    pub makes_keys: D,
}

#[repr(C)]
pub struct ContainerInfo {
    pub version: D,
    pub reserved: D,
    pub sig_len: D,
    pub sig: Bytes,
    pub kx_len: D,
    pub kx: Bytes,
}

#[repr(C)]
pub struct FileInfo {
    pub version: D,
    pub size: D,
    pub access: D,
}

#[repr(C)]
pub struct FreeSpace {
    pub version: D,
    pub bytes: D,
    pub containers: D,
    pub most_containers: D,
}

#[repr(C)]
pub struct KeySizes {
    pub version: D,
    pub least: D,
    pub usual: D,
    pub most: D,
    pub step: D,
}

#[repr(C)]
pub struct SigningInfo {
    pub version: D,
    pub container: u8,
    pub key_spec: D,
    pub flags: D,
    pub hash: D,
    pub data: Bytes,
    pub data_len: D,
    pub signed: Bytes,
    pub signed_len: D,
    pub padding: *mut c_void,
    pub padding_kind: D,
}

#[repr(C)]
pub struct DecryptInfo {
    pub version: D,
    pub container: u8,
    pub key_spec: D,
    pub data: Bytes,
    pub data_len: D,
    // Only there from structure version 2 on.
    pub padding: *mut c_void,
    pub padding_kind: D,
}

#[repr(C)]
pub struct AgreementInfo {
    pub version: D,
    pub container: u8,
    pub flags: D,
    pub key_len: D,
    pub key: Bytes,
    pub reserved: Bytes,
    pub reserved_len: D,
    /// Out: which agreement this is.
    pub agreement: u8,
}

#[repr(C)]
pub struct DeriveInfo {
    pub version: D,
    pub flags: D,
    pub function: Wide,
    pub agreement: u8,
    pub parameters: *const ParameterList,
    pub key: Bytes,
    pub key_len: D,
    pub algorithm: Wide,
    pub algorithm_class: D,
}

#[repr(C)]
pub struct ParameterList {
    pub version: D,
    pub count: D,
    pub list: *const Parameter,
}

#[repr(C)]
pub struct Parameter {
    pub len: D,
    pub kind: D,
    pub data: *const c_void,
}
