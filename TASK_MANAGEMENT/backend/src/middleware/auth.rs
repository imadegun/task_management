use axum::{   
    extract::Request,   
    http::{header,StatusCode},
    middleware::Next,
    response::Response,
    body::Body,
};

use std::sync::Arc;

use crate::utils::jwt;


pub async fn auth_middleware(
    mut req: Request<Body>,
    next: Next,
) -> Result<Response,StatusCode> 
{
    // Extract state from request extensions
    let state = req.extensions().get::<Arc<AppState>>().cloned().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|auth|auth.strip_prefix("Bearer "));

    let token = match auth_header {
        Some(token) => token,
        None => return Err(StatusCode::UNAUTHORIZED),
    };
   
   // Decode the JWT token and extract claims
   let claims = match jwt::decode_token(token, &state.jwt_secret) {
       Ok(claims) => claims,
       Err(_) => return Err(StatusCode::UNAUTHORIZED),
   };

   //add user to request extensions
   let user_id: i32 = claims.sub.parse().map_err(|_| StatusCode::UNAUTHORIZED)?;
   req.extensions_mut().insert(user_id);
   req.extensions_mut().insert(claims.email.clone());

   Ok(next.run(req).await)
}

pub struct AppState{
    pub jwt_secret: String,
    pub pool: sqlx::PgPool,
}