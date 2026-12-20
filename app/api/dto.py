"""API 请求/响应 DTO。"""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class ModelConfigDTO(BaseModel):
    inherit_global: Optional[bool] = None
    base_url: str = "https://api.deepseek.com/v1"
    api_key: str = ""
    model: str = "deepseek-chat"
    protocol: str = "auto"
    prompt_version: str = ""
    # 任务级端点池：非空时覆盖单端点字段，走池化调度
    providers: Optional[list[dict[str, Any]]] = None


class FofaConfigDTO(BaseModel):
    key: str = ""
    base_url: str = ""
    max_pages: int = 20
    page_size: int = 100
    intent_mode: str = ""
    skip_site_recon: bool = False   # 单站协作：跳过入口盘点(site_map)侦察，省 token
    allow_duplicate_hosts: bool = False  # 手动清单强制覆盖跨任务 host 去重


class EngineConfigDTO(BaseModel):
    """多引擎配置。"""
    key: str = ""
    base_url: str = ""


class AuthBindingDTO(BaseModel):
    """一条用户凭据绑定：可绑 URL/host/*，字段可空，由后端 normalize 分辨类型。"""
    target: str = "*"
    username: str = ""
    password: str = ""
    cookie: str = ""
    authorization: str = ""
    login_url: str = ""
    raw: str = ""
    note: str = ""


class CreateTaskRequest(BaseModel):
    name: str
    src_type: str = "edusrc"
    vuln_types: list[str] = Field(default_factory=list)
    src_rules: str = ""
    target_source: str = "pool"                                # pool=测绘资产库 / manual / both / site
    engine: str = ""                                           # 兼容占位（Hunter 不再做测绘）
    fofa_query: str = ""
    recon_job_id: str = ""                                     # 可选：只挖指定测绘任务筛出的资产
    manual_targets: list[str] = Field(default_factory=list)
    auth_bindings: list[AuthBindingDTO] = Field(default_factory=list)
    model_config_data: ModelConfigDTO = Field(default_factory=ModelConfigDTO)
    fofa_config: FofaConfigDTO = Field(default_factory=FofaConfigDTO)
    engine_config: EngineConfigDTO = Field(default_factory=EngineConfigDTO)  # 引擎 Key/URL
    concurrency: int = 3
    deepen_cap: int = 2
    auto_killsweep: bool = True


class PartialModelConfigDTO(BaseModel):
    inherit_global: Optional[bool] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model: Optional[str] = None
    protocol: Optional[str] = None
    prompt_version: Optional[str] = None
    providers: Optional[list[dict[str, Any]]] = None


class TaskModelsProbeRequest(BaseModel):
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    key_ref: Optional[str] = None
    protocol: Optional[str] = None


class PartialFofaConfigDTO(BaseModel):
    key: Optional[str] = None
    base_url: Optional[str] = None
    max_pages: Optional[int] = None
    page_size: Optional[int] = None
    intent_mode: Optional[str] = None
    skip_site_recon: Optional[bool] = None
    allow_duplicate_hosts: Optional[bool] = None


class PartialEngineConfigDTO(BaseModel):
    key: Optional[str] = None
    base_url: Optional[str] = None


class UpdateTaskRequest(BaseModel):
    name: Optional[str] = None
    src_type: Optional[str] = None
    vuln_types: Optional[list[str]] = None
    src_rules: Optional[str] = None
    target_source: Optional[str] = None
    engine: Optional[str] = None                                 # 兼容占位
    fofa_query: Optional[str] = None
    recon_job_id: Optional[str] = None
    manual_targets: Optional[list[str]] = None
    auth_bindings: Optional[list[AuthBindingDTO]] = None
    model_config_data: Optional[PartialModelConfigDTO] = None
    fofa_config: Optional[PartialFofaConfigDTO] = None
    engine_config: Optional[PartialEngineConfigDTO] = None
    concurrency: Optional[int] = None
    deepen_cap: Optional[int] = None
    auto_killsweep: Optional[bool] = None


class DirectiveRequest(BaseModel):
    """向运行中 worker 注入的人工实时指令。"""
    directive: str = Field(..., min_length=1, max_length=2000)


class TaskStats(BaseModel):
    queued: int = 0
    scanning: int = 0
    done: int = 0
    dead: int = 0
    skipped: int = 0
    findings_total: int = 0
    pending_review: int = 0
    accepted: int = 0
    ignored: int = 0
    deepen: int = 0
    killsweep: int = 0
    review_pending: int = 0
    submit_ready: int = 0
    rejected: int = 0
    archived: int = 0
    archived_write: int = 0
    hosts_total: int = 0
    hosts_checked: int = 0
    checked: int = 0


class TaskResponse(BaseModel):
    id: str
    name: str
    status: str
    src_type: str
    vuln_types: list[str]
    target_source: str
    engine: str = ""
    fofa_query: str
    recon_job_id: str = ""
    concurrency: int
    deepen_cap: int = 2
    auto_killsweep: bool = True
    src_rules: str = ""
    manual_targets: list[str] = Field(default_factory=list)
    auth_bindings: list[dict] = Field(default_factory=list)
    model_config_data: dict = Field(default_factory=dict)
    fofa_config: dict = Field(default_factory=dict)
    engine_config: dict = Field(default_factory=dict)
    llm_usage: dict = Field(default_factory=dict)
    engine_usage: dict = Field(default_factory=dict)
    created_at: str
    updated_at: str
    stats: Optional[TaskStats] = None
    pending_user_review: int = 0
    is_top: bool = False


class LLMSettingsDTO(BaseModel):
    mode: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model: Optional[str] = None
    protocol: Optional[str] = None
    temperature: Optional[float] = None
    providers: Optional[list[dict[str, Any]]] = None
    # 读图能力（可选）：enabled=False 时 worker 不注册 view_image，零额外 token
    vision_enabled: Optional[bool] = None
    vision_model: Optional[str] = None
    vision_max_tokens: Optional[int] = None


class FofaSettingsDTO(BaseModel):
    key: Optional[str] = None
    base_url: Optional[str] = None
    max_pages: Optional[int] = None
    page_size: Optional[int] = None
    default_intent_mode: Optional[str] = None


class EngineSettingsDTO(BaseModel):
    """单个搜索引擎的设置。"""
    key: Optional[str] = None
    base_url: Optional[str] = None


class DefaultsSettingsDTO(BaseModel):
    concurrency: Optional[int] = None
    deepen_cap: Optional[int] = None
    skip_score_threshold: Optional[float] = None
    worker_prompt_version: Optional[str] = None
    engine: Optional[str] = None


class UiSettingsDTO(BaseModel):
    theme: Optional[str] = None
    accentHue: Optional[int] = None
    wallpaperKind: Optional[str] = None
    wallpaperUrl: Optional[str] = None
    wallpaperFit: Optional[str] = None
    wallpaperDim: Optional[float] = None
    # 卡片透明度（0.3~1.0，1 = 不透明）：列表卡/任务卡/通杀卡的背景 alpha
    cardAlpha: Optional[float] = None
    # 玻璃模式：off 关闭 / liquid 液态玻璃 / solid 玻璃砖（减少透明度）
    glassMode: Optional[str] = None
    glass: Optional[bool] = None   # 兼容旧客户端
    saved: Optional[bool] = None


class SettingsUpdateRequest(BaseModel):
    llm: Optional[LLMSettingsDTO] = None
    fofa: Optional[FofaSettingsDTO] = None
    engines: Optional[dict[str, EngineSettingsDTO]] = None   # 按引擎名索引
    defaults: Optional[DefaultsSettingsDTO] = None
    ui: Optional[UiSettingsDTO] = None
