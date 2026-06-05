// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput};

/// 为单字段 tuple enum variant 生成 `From<Inner>` 和 `TryFrom<Enum>`。
///
/// 该宏只处理外部消息 enum 的机械转换：每个 variant 必须恰好包含一个未命名字段。
/// `TryFrom` 在 variant 不匹配时返回错误，不会检查内部消息的业务有效性。
#[proc_macro_derive(EnumConversion)]
pub fn derive_enum_converters(input: TokenStream) -> TokenStream {
    // 解析调用方传入的 derive 输入，后续错误会以编译期诊断暴露。
    let input = parse_macro_input!(input as DeriveInput);

    // 保留 enum 名称和泛型，生成的 impl 与原类型保持相同泛型边界。
    let enum_name = &input.ident;
    let generics = &input.generics;

    // 只有 enum 输入才有 variant 到内部消息类型的转换关系。
    if let Data::Enum(enum_data) = &input.data {
        let result: Result<TokenStream, String> = enum_data
            .variants
            .iter()
            .map(|variant| {
                let variant_name = &variant.ident;
                if variant.fields.len() != 1 {
                    return Err("enum variant must have exactly one field".into());
                }
                if let syn::Fields::Unnamed(fields) = &variant.fields {
                    if let Some(struct_name) = fields.unnamed.first() {
                        let expanded = quote! {
                            impl #generics From<#struct_name> for #enum_name #generics {
                                fn from(struct_value: #struct_name) -> Self {
                                    Self::#variant_name(struct_value)
                                }
                            }

                            impl #generics TryFrom<#enum_name #generics> for #struct_name {
                                type Error = anyhow::Error;

                                fn try_from(msg: #enum_name #generics) -> Result<Self, Self::Error> {
                                    match msg {
                                        #enum_name::#variant_name(m) => Ok(m),
                                        _ => Err(anyhow::anyhow!("invalid message type")),
                                    }
                                }
                            }
                        };
                        return Ok(Into::<TokenStream>::into(expanded));
                    }
                }
                Err(format!("missing unnamed field in variant {}", variant_name))
            })
            .collect();

        return match result {
            Ok(token_stream) => token_stream,
            Err(error_message) => syn::Error::new_spanned(input, error_message)
                .to_compile_error()
                .into(),
        };
    }

    // 非 enum 输入直接返回编译错误，避免生成无意义的转换 impl。
    let error_message: &str = "This derive macro only supports enum types";
    syn::Error::new_spanned(input, error_message)
        .to_compile_error()
        .into()
}
