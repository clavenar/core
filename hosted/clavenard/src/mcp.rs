//! Export one owner-approved audit summary through a local MCP stdio session.

use crate::goals::GoalId;
use crate::local;
use crate::protocol::{Operation, Reply};
use rmcp::model::{
    ErrorData, Implementation, ListResourcesResult, PaginatedRequestParams, ProtocolVersion,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{RoleServer, ServerHandler, ServiceExt};
use std::borrow::Cow;
use std::io;
use std::path::PathBuf;

const MAX_MCP_FRAME: usize = 4096;
const VERSION: ProtocolVersion = ProtocolVersion::V_2025_11_25;
const MIME_TYPE: &str = "application/json";

struct AuditResource {
    runtime: PathBuf,
    goal: GoalId,
    expected: String,
    resource: Resource,
}

impl AuditResource {
    fn summary(&self) -> io::Result<String> {
        let response = local::call(
            &self.runtime,
            Operation::GoalAudit {
                id: self.goal.clone(),
            },
        )?;
        match response.result {
            Reply::GoalAudit { packet } if packet.record.goal.id == self.goal => Ok(
                serde_json::to_string(&packet.verify(Some(&self.expected))?)?,
            ),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the approved closed goal audit is unavailable",
            )),
        }
    }
}

impl ServerHandler for AuditResource {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_resources().build())
            .with_protocol_version(VERSION)
            .with_server_info(Implementation::new("clavenard", env!("CARGO_PKG_VERSION")))
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[VERSION])
    }

    async fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        if request.is_some_and(|request| request.cursor.is_some()) {
            return Err(ErrorData::invalid_params(
                "unexpected resource cursor",
                None,
            ));
        }
        self.summary().map_err(|_| unavailable())?;
        Ok(ListResourcesResult::with_all_items(vec![
            self.resource.clone(),
        ]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        if request.uri != self.resource.uri {
            return Err(unavailable());
        }
        let text = self.summary().map_err(|_| unavailable())?;
        let contents = ResourceContents::text(text, request.uri).with_mime_type(MIME_TYPE);
        Ok(ReadResourceResult::new(vec![contents]).into())
    }
}

fn unavailable() -> ErrorData {
    ErrorData::resource_not_found("the approved audit summary is unavailable", None)
}

pub fn serve(runtime: PathBuf, goal: GoalId, expected: String) -> io::Result<()> {
    let uri = format!("clavenar://goals/{}/audit/{expected}", goal.as_str());
    let resource = Resource::new(uri, "goal-audit-summary").with_mime_type(MIME_TYPE);
    let service = AuditResource {
        runtime,
        goal,
        expected,
        resource,
    };
    service.summary()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?
        .block_on(async move {
            let (input, output) = rmcp::transport::stdio_pipes();
            let transport =
                AsyncRwTransport::new(input, output).with_max_line_length(MAX_MCP_FRAME);
            let running = service.serve(transport).await.map_err(io::Error::other)?;
            running.waiting().await.map_err(io::Error::other)?;
            Ok(())
        })
}
