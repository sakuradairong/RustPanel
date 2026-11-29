/*
 * @Descripttion: 
 * @version: 
 * @Author: Wynters
 * @Date: 2024-05-05 20:56:38
 * @LastEditTime: 2024-06-02 17:43:34
 * @FilePath: \RustPanel\src\lib.rs
 */
extern crate actix_web;
extern crate diesel;
extern crate crypto;
extern crate lazy_static;
rust_i18n::i18n!();
pub mod service;
pub mod common;
pub mod errors;
pub mod models;
pub mod api;
pub mod repository;
pub mod privileged;
pub mod audit;
pub mod secrets;
pub mod test;

#[cfg(target_os = "linux")]
mod local_fs;
#[cfg(target_os = "linux")]
pub mod maintenance;
#[cfg(target_os = "linux")]
pub mod backup;

#[cfg(target_os = "linux")]
pub mod changes;
#[cfg(target_os = "linux")]
pub mod compose;

pub mod limits;

#[cfg(target_os = "linux")]
pub mod release_manifest;
