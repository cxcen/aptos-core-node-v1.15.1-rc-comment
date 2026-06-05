// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use proc_macro::TokenStream;
use proc_macro2::Ident;
use quote::{format_ident, quote};
use syn::{
    parse_macro_input, AngleBracketedGenericArguments, Attribute, Data, DataStruct, DeriveInput,
    Fields, FieldsNamed, GenericArgument, Meta, MetaList, NestedMeta, Path, PathArguments,
    PathSegment, Type, TypePath,
};

/// 为具名字段 struct 生成 `aptos_logger::Schema` 访问逻辑和链式 setter。
///
/// `#[schema(debug|display|serde)]` 只决定字段写入日志时的格式化方式。宏不会做采样、
/// 脱敏或权限判断；调用方必须确保放入 schema 的字段适合出现在日志中。
#[proc_macro_derive(Schema, attributes(schema))]
pub fn derive(input: TokenStream) -> TokenStream {
    // 解析 derive 输入并把不支持的形状变成编译期 panic。
    let input = parse_macro_input!(input as DeriveInput);
    let name = input.ident;
    let fields = match input.data {
        Data::Struct(DataStruct {
            fields: Fields::Named(FieldsNamed { named, .. }),
            ..
        }) => named,
        _ => panic!("derive(Schema) only supports structs with named fields"),
    };
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let fields: Vec<StructField> = fields
        .iter()
        .map(|f| {
            let ty = f.ty.clone();
            let value_type = extract_attr(&f.attrs);

            let inner_ty = extract_internal_type(&ty).cloned();
            StructField {
                value_type,
                ident: f.ident.clone(),
                ty: f.ty.clone(),
                inner_ty,
            }
        })
        .collect();

    let setters = fields.iter().map(|f| {
        let ident = &f.ident;

        if let Some(ty) = &f.inner_ty {
            quote! {
                pub fn #ident(mut self, #ident: #ty) -> Self {
                    self.#ident = ::std::option::Option::Some(#ident);
                    self
                }
            }
        } else {
            let ty = &f.ty;
            quote! {
                pub fn #ident(mut self, #ident: #ty) -> Self {
                    self.#ident = #ident;
                    self
                }
            }
        }
    });

    // 为每个字段生成 visit_pair 调用；Option 字段只在 Some 时写入日志。
    let visitor = format_ident!("visitor");
    let from_serde = quote! { ::aptos_logger::Value::from_serde };
    let from_display = quote! { ::aptos_logger::Value::from_display };
    let from_debug = quote! { ::aptos_logger::Value::from_debug };
    let key_new = quote! { ::aptos_logger::Key::new };
    let visits = fields.iter().map(|f| {
        let ident = f.ident.as_ref().unwrap();
        let ident_str = ident.to_string();

        let from_fn = match f.value_type {
            Some(ValueType::Display) => &from_display,
            Some(ValueType::Debug) => &from_debug,
            Some(ValueType::Serde) | None => &from_serde,
        };
        if f.inner_ty.is_some() {
            quote! {
                if let Some(#ident) = &self.#ident {
                    #visitor.visit_pair(#key_new(#ident_str), #from_fn(#ident));
                }
            }
        } else {
            quote! {
                #visitor.visit_pair(#key_new(#ident_str), #from_fn(&self.#ident));
            }
        }
    });

    // 使用 quasi-quotation 生成 setter 和 Schema::visit 实现。
    let expanded = quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            #(#setters)*
        }

        impl #impl_generics ::aptos_logger::Schema for #name #ty_generics #where_clause {
            fn visit(&self, visitor: &mut dyn ::aptos_logger::Visitor) {
                #(#visits)*
            }
        }
    };

    // 把生成的 token 返回给编译器继续类型检查。
    TokenStream::from(expanded)
}

#[derive(Debug)]
enum ValueType {
    Debug,
    Display,
    Serde,
}

#[derive(Debug)]
struct StructField {
    value_type: Option<ValueType>,
    ident: Option<Ident>,
    ty: Type,
    /// 如果字段类型是 `Option<T>`，这里记录内部的 `T`。
    inner_ty: Option<Type>,
}

fn extract_internal_type(ty: &Type) -> Option<&Type> {
    if let Type::Path(TypePath {
        qself: None,
        path: Path { segments, .. },
    }) = ty
    {
        if let Some(PathSegment { ident, arguments }) = segments.first() {
            // 只识别最外层的 Option<T>，嵌套或类型别名由调用方自行处理。
            if ident == "Option" {
                if let PathArguments::AngleBracketed(AngleBracketedGenericArguments {
                    args, ..
                }) = arguments
                {
                    if let Some(GenericArgument::Type(ty)) = args.first() {
                        return Some(ty);
                    }
                }
            }
        }
    }

    None
}

fn extract_attr(attrs: &[Attribute]) -> Option<ValueType> {
    for attr in attrs {
        if let Meta::List(MetaList { path, nested, .. }) = attr.parse_meta().unwrap() {
            for segment in path.segments {
                // 只处理 #[schema(...)] attribute，其他 attribute 保持给编译器或下游宏处理。
                if segment.ident == "schema" {
                    if let Some(meta) = (&nested).into_iter().next() {
                        let path = if let NestedMeta::Meta(Meta::Path(path)) = meta {
                            path
                        } else {
                            panic!("unsupported schema attribute");
                        };

                        match path.segments.first().unwrap().ident.to_string().as_ref() {
                            "debug" => return Some(ValueType::Debug),
                            "display" => return Some(ValueType::Display),
                            "serde" => return Some(ValueType::Serde),
                            _ => panic!("unsupported schema attribute"),
                        }
                    }
                }
            }
        }
    }

    None
}
