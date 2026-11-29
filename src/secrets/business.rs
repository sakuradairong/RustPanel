//! Business ingress: immutable, scoped references; no plaintext read API.
use super::MasterKey;
use crate::{changes::Error, service::db::DBPool};

pub fn store(
    pool: &DBPool,
    key: &MasterKey,
    actor: i32,
    purpose: &str,
    prefix: &str,
    plain: &[u8],
) -> Result<(i32, String), Error> {
    let name = format!("{prefix}/{}", crate::privileged::runner::new_operation_id());
    let mut conn = pool
        .get()
        .map_err(|_| Error::new(503, "control database unavailable"))?;
    conn.immediate_transaction(|conn| {
        use diesel::{sql_query,sql_types::{BigInt,Integer},RunQueryDsl};
        #[derive(diesel::QueryableByName)] struct Active { #[diesel(sql_type=BigInt)] n:i64 }
        let active:Active=sql_query("SELECT COUNT(*) AS n FROM rp_users WHERE id=? AND status=0 AND must_change_password=0").bind::<Integer,_>(actor).get_result(conn)?;
        if active.n!=1 {return Err(Error::new(403,"active credential owner required"));}

        let permission=if purpose=="postgres" {"docker:write"}else{"cert:issue"};
        if !crate::service::rbac::user_has_permission(conn,actor,permission).map_err(|_|Error::new(503,"authorization unavailable"))? { return Err(Error::new(403,"credential write permission required")); }
        let secret_id=super::put_secret(conn,key,purpose,&name,plain).map_err(|_|Error::new(503,"encrypted credential storage unavailable"))?;
        let intent=crate::audit::begin_intent_conn(conn,crate::audit::IntentSpec{
            operation_id:crate::privileged::runner::new_operation_id(),actor_id:Some(actor),request_id:None,
            action:"secret.import".into(),resource:Some(name.clone()),params:serde_json::json!({"secret_id":secret_id,"purpose":purpose,"key_id":key.key_id()}),ip:None,
        })?;
        crate::audit::complete_intent_conn(conn,&intent,crate::audit::Outcome::Success,None,serde_json::json!({"secret_ref":name}),None)?;
        Ok((secret_id,name.clone()))
    })
}
