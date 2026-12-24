//! Complete verification question dispatch covering all declarative scenario questions,
//! specifier resolution, symbolic/concrete dataplane queries, and `NodeSpecifier` glob expansion.

macro_rules! with_nonempty {
    ($rq:ident, $method:ident, $val:expr) => {{
        let v = $val;
        if !v.is_empty() {
            $rq = $rq.$method(v);
        }
    }};
}

macro_rules! with_some {
    ($rq:ident, $method:ident, $opt:expr) => {
        if let Some(v) = $opt {
            $rq = $rq.$method(v);
        }
    };
}

macro_rules! exec_nodes {
    ($q:expr, $nodes:expr, $target:expr) => {{
        let mut rq = $q;
        with_nonempty!(rq, with_nodes, $nodes);
        rq.execute($target)
    }};
}

macro_rules! with_opts {
    ($init:expr $(, nonempty $nm:ident($nv:expr))* $(, some $sm:ident($sv:expr))*) => {{
        let mut rq = $init;
        $(with_nonempty!(rq, $nm, $nv);)*
        $(with_some!(rq, $sm, $sv);)*
        rq
    }};
}

macro_rules! nodes_dispatch {
    ($q:expr, $nodes:expr, $target:expr, { $($($pat:literal)|+ => $ty:ident),+ $(,)? }) => {
        match $q {
            $($($pat)|+ => return Ok(exec_nodes!($ty::new(), $nodes, $target)),)+
            _ => {}
        }
    };
}

mod catalog;
mod differential;
mod dispatch;
mod inferred_tables;
mod lazy;
mod params;
mod reachability;
mod segmentation;
#[cfg(test)]
mod tests;

pub use catalog::SUPPORTED_QUESTIONS;
pub use differential::{dispatch_question_differential, parse_exclusions};
pub use dispatch::dispatch_question;
pub(crate) use dispatch::dispatch_resiliency_with_cached_failover;
pub use params::expand_node_patterns;
pub(crate) use params::match_single_node_token;
