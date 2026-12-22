//! Crate-internal DRY macros for repetitive builder methods and enum `as_str`/`Display` impls.

macro_rules! impl_enum_str {
    ($ty:ident { $($var:ident => $s:literal),+ $(,)? }) => {
        impl $ty {
            /// Returns the canonical snake-case string representation.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$var => $s,)+ }
            }
        }
    };
    ($ty:ident + Display { $($var:ident => $s:literal),+ $(,)? }) => {
        impl_enum_str!($ty { $($var => $s,)+ });
        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

macro_rules! impl_ir_builders {
    (insert_str: $($(#[$m:meta])* $fn_name:ident => $field:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: impl Into<String>) -> Self {
                self.$field.insert(val.into());
                self
            }
        )*
    };
    (push_str: $($(#[$m:meta])* $fn_name:ident => $field:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: impl Into<String>) -> Self {
                self.$field.push(val.into());
                self
            }
        )*
    };
    (push_val: $($(#[$m:meta])* $fn_name:ident => $field:ident : $ty:ty),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: $ty) -> Self {
                self.$field.push(val);
                self
            }
        )*
    };
    (set_bool: $($(#[$m:meta])* $fn_name:ident => $field:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub const fn $fn_name(mut self, val: bool) -> Self {
                self.$field = val;
                self
            }
        )*
    };
    (set_val: $($(#[$m:meta])* $fn_name:ident => $field:ident : $ty:ty),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: $ty) -> Self {
                self.$field = val;
                self
            }
        )*
    };
    (some_const: $($(#[$m:meta])* $fn_name:ident => $field:ident : $ty:ty),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub const fn $fn_name(mut self, val: $ty) -> Self {
                self.$field = Some(val);
                self
            }
        )*
    };
    (some_str: $($(#[$m:meta])* $fn_name:ident => $field:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: impl Into<String>) -> Self {
                self.$field = Some(val.into());
                self
            }
        )*
    };
    (collect_str: $($(#[$m:meta])* $fn_name:ident => $field:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, vals: impl IntoIterator<Item = impl Into<String>>) -> Self {
                self.$field = vals.into_iter().map(Into::into).collect();
                self
            }
        )*
    };
    (collect_val: $($(#[$m:meta])* $fn_name:ident => $field:ident : $ty:ty),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, vals: impl IntoIterator<Item = $ty>) -> Self {
                self.$field = vals.into_iter().collect();
                self
            }
        )*
    };
    (sub_some_str: $($(#[$m:meta])* $fn_name:ident => $sub:ident . $field:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: impl Into<String>) -> Self {
                self.$sub().$field = Some(val.into());
                self
            }
        )*
    };
    (sub_some_val: $($(#[$m:meta])* $fn_name:ident => $sub:ident . $field:ident : $ty:ty),* $(,)?) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $fn_name(mut self, val: $ty) -> Self {
                self.$sub().$field = Some(val);
                self
            }
        )*
    };
}
