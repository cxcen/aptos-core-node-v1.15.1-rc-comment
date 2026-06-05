// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为了在 poem-openapi 中使用某个类型，该类型必须根据使用场景实现一组特定 trait。
//! 例如，如果某个 endpoint 返回的结构体中包含该类型，它就必须实现 Type。通常可以
//! 通过派生 Object、Enum、Union 等 trait 获得这些实现，但有些场景无法直接派生。
//!
//!   - 类型不便修改，例如位于 aptos-core 中关系较远的 crate，或者完全不同的 crate；
//!     move 相关类型就是典型例子。
//!   - 类型无法直接表达为 OpenAPI schema。例如某个 enum 同时包含带值和不带值的变体；
//!     OpenAPI 要求类型要么是 union（带值变体），要么是 enum（不带值变体）。
//!   - 希望以不同于标准表示的方式序列化数据。HexEncodedBytes 就是一个例子：内部是
//!     `Vec<u8>`，但已知其语义是 hex，因此更适合在 schema 中表示为 0x string。
//!
//! 这些宏只辅助 schema/doc generation，为类型补齐 poem-openapi 所需 trait；它们不改变
//! endpoint 的运行时 API 行为，也不改变实际序列化格式之外的业务语义。
//!
//! 每个宏会在各自 rustdoc 中进一步说明。

/// 允许某个类型出现在供 poem-openapi 使用的 request / response 类型中。
/// 使用该宏的类型必须实现 Serialize 和 Deserialize，这样才能编码为 JSON / string。
///
/// 该宏用于声明希望在 OpenAPI spec 中呈现的类型形态。例如，如果类型序列化后只是
/// string，通常会这样调用：
///
///   impl_poem_type!(MyType, "string", ());
///
/// 如果类型更复杂，并且希望它在 spec 中显示为 "object"，可以这样调用：
///
///   impl_poem_type!(MyType, "object", ());
///
/// 该宏支持给生成的 schema 附加额外 metadata。例如可以这样调用：
///
///   impl_poem_type!(
///       HexEncodedBytes,
///       "string",
///       (
///           example = Some(serde_json::Value::String(
///               "0x88fbd33f54e1126269769780feb24480428179f552e2313fbe571b72e62a1ca1".to_string())),
///           description = Some("A hex encoded string"),
///       )
///   );
///
/// 如需查看可写入生成 schema 的不同 metadata，请参考 MetaSchema：
/// <https://github.com/poem-web/poem/blob/master/poem-openapi/src/registry/mod.rs>
#[macro_export]
macro_rules! impl_poem_type {
    ($ty:ty, $spec_type:literal, ($($key:ident = $value:expr),*)) => {

        impl ::poem_openapi::types::Type for $ty {
            const IS_REQUIRED: bool = true;

            type RawValueType = Self;

            type RawElementValueType = Self;

            fn name() -> std::borrow::Cow<'static, str> {
                format!("string({})", stringify!($ty)).into()
            }

            // 为该类型生成 MetaSchema，以便 `schema_ref` 可以引用它。另一种做法是让
            // `schema_ref` 在当前位置内联生成 schema，但那会让 spec 中出现大量重复。
            //
            // 例如：
            //
            //   gas_unit_price:
            //     $ref: "#/components/schemas/U64"
            //
            // 它引用的是：
            //
            //   components:
            //       U64:
            //         type: string
            //         pattern: [0-9]+
            fn register(registry: &mut poem_openapi::registry::Registry) {
                registry.create_schema::<Self, _>(stringify!($ty).to_string(), |_registry| {
                    #[allow(unused_mut)]
                    let mut meta_schema = poem_openapi::registry::MetaSchema::new($spec_type);
                    $(
                    meta_schema.$key = $value;
                    )*
                    meta_schema
                })
            }

            // 该函数决定此类型出现在 spec 中时的 schema 形态。这里返回的是指向上面
            // 生成类型 schema 的引用。
            fn schema_ref() -> ::poem_openapi::registry::MetaSchemaRef {
                ::poem_openapi::registry::MetaSchemaRef::Reference(format!("{}", stringify!($ty)))
            }

            fn as_raw_value(&self) -> Option<&Self::RawValueType> {
                Some(self)
            }

            fn raw_element_iter<'a>(
                &'a self,
            ) -> Box<dyn Iterator<Item = &'a Self::RawElementValueType> + 'a> {
                Box::new(self.as_raw_value().into_iter())
            }
        }

        impl ::poem_openapi::types::ParseFromJSON for $ty {
            fn parse_from_json(value: Option<serde_json::Value>) -> ::poem_openapi::types::ParseResult<Self> {
                let value = value.unwrap_or_default();
                Ok(::serde_json::from_value(value)?)
            }
        }

        impl ::poem_openapi::types::ToJSON for $ty {
            fn to_json(&self) -> Option<serde_json::Value> {
                serde_json::to_value(self).ok()
            }
        }

        impl ::poem_openapi::types::ToHeader for $ty {
            fn to_header(&self) -> Option<::poem::http::HeaderValue> {
                let string = serde_json::to_value(self).ok()?.to_string();
                ::poem::http::HeaderValue::from_str(&string).ok()
            }
        }

        impl ::poem_openapi::types::IsObjectType for $ty {}
    };
}

/// 为类型实现 poem-openapi endpoint handler 参数所需 trait，典型场景是 `Path<T>`。
/// 该能力要求类型实现 FromStr，因此单独放在这个宏中。
#[macro_export]
macro_rules! impl_poem_parameter {
    ($($ty:ty),*) => {
        $(
        impl ::poem_openapi::types::ParseFromParameter for $ty {
            fn parse_from_parameter(value: &str) -> ::poem_openapi::types::ParseResult<Self> {
                $crate::percent_encoding::percent_decode_str(value)
                    .decode_utf8()
                    .map_err(::poem_openapi::types::ParseError::custom)?
                    .parse()
                    .map_err(::poem_openapi::types::ParseError::custom)
            }
        }

        impl ::poem_openapi::types::ParseFromMultipartField for $ty {
            async fn parse_from_multipart(field: Option<::poem::web::Field>) -> ::poem_openapi::types::ParseResult<Self> {
                match field {
                    Some(field) => Ok(field.text().await?.parse()?),
                    None => Err(::poem_openapi::types::ParseError::expected_input()),
                }
            }
        }

        )*
    };
}

#[cfg(test)]
mod test {
    #[allow(unused_imports)]
    use poem_openapi::types::ParseFromParameter;
    use serde::{Deserialize, Serialize};
    use std::str::FromStr;

    #[allow(dead_code)]
    #[derive(Debug, Deserialize, Serialize)]
    struct This {
        value: String,
    }

    #[derive(Debug, Deserialize, Serialize)]
    struct That(pub String);

    impl FromStr for That {
        type Err = String;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            Ok(That(s.to_string()))
        }
    }

    impl_poem_type!(This, "string", ());
    impl_poem_type!(That, "string", ());
    impl_poem_parameter!(That);

    #[test]
    fn test() {
        assert_eq!(
            That::parse_from_parameter("0x1::coin::CoinStore::%3C0x1::aptos_coin::AptosCoin%3E")
                .unwrap()
                .0,
            "0x1::coin::CoinStore::<0x1::aptos_coin::AptosCoin>".to_string(),
        );
    }
}
