import axios, {
  AxiosBasicCredentials,
  AxiosProgressEvent,
  AxiosRequestConfig,
} from "axios";
import type { Base64, DateTimeString } from "@/types/common";
import {
  isCleanupResult,
  isConfig,
  isConvertersResponse,
  isGraphResponse,
  isMainStderr,
  isPcapOverIPResponse,
  isPcapsResponse,
  isProcessStderr,
  isSearchResponse,
  isStatistics,
  isStreamData,
  isTagsResponse,
  isWebhooks,
} from "./apiClient.guard";

const client = axios.create({
  baseURL: "/api/",
});

type SideInfo = {
  Host: string;
  Port: number;
  Bytes: number;
};

export type Stream = {
  ID: number;
  Protocol: string;
  Client: SideInfo;
  Server: SideInfo;
  FirstPacket: DateTimeString; // TODO: use moment
  LastPacket: DateTimeString;
  Index: string;
};

export type Result = {
  Stream: Stream;
  Tags: string[];
};

/** @see {isError} ts-auto-guard:type-guard */
export type Error = {
  Error: string;
};

export type DataRegexes = {
  Client: string[] | null;
  Server: string[] | null;
};

/** @see {isSearchResult} ts-auto-guard:type-guard */
export type SearchResult = {
  Debug: string[];
  Results: Result[];
  Elapsed: number;
  Offset: number;
  /** If there are more results available to load */
  MoreResults: boolean;
  DataRegexes: DataRegexes;
};

/** @see {isSearchResponse} ts-auto-guard:type-guard */
export type SearchResponse = SearchResult | Error;

export type Data = {
  Direction: number;
  Content: Base64;
  Time?: DateTimeString;
  ContentType: string | undefined;
};

/** @see {isStreamData} ts-auto-guard:type-guard */
export type StreamData = {
  Stream: Stream;
  Data: Data[];
  Tags: string[];
  Converters: string[];
  ActiveConverter: string;
};

/** @see {isStatistics} ts-auto-guard:type-guard */
export type Statistics = {
  IndexCount: number;
  IndexLockCount: number;
  PcapCount: number;
  ImportJobCount: number;
  StreamCount: number;
  StreamRecordCount: number;
  PacketCount: number;
  PacketRecordCount: number;
  MergeJobRunning: boolean;
  TaggingJobRunning: boolean;
  ConverterJobRunning: boolean;
};

/** @see {isMainStderr} ts-auto-guard:type-guard */
export type MainStderr = string[];

/** @see {isConfig} ts-auto-guard:type-guard */
export type Config = {
  AutoInsertLimitToQuery: boolean;
};

export type PcapInfo = {
  Filename: string;
  Filesize: number;
  PacketTimestampMin: DateTimeString; // TODO: use moment
  PacketTimestampMax: DateTimeString;
  ParseTime: DateTimeString;
  PacketCount: number;
};

/** @see {isPcapsResponse} ts-auto-guard:type-guard */
export type PcapsResponse = PcapInfo[];

/** @see {isCleanupResult} ts-auto-guard:type-guard */
export type CleanupResult = {
  RetentionMinutes: number;
  Cutoff: DateTimeString;
  RemovedPcaps: number;
  RetainedPcaps: number;
  RemovedBytes: number;
  RetainedBytes: number;
  StreamCount: number;
  PacketCount: number;
  Warnings: string[];
};

export type ProcessStats = {
  Running: boolean;
  ExitCode: number;
  Pid: number;
  Errors: number;
};

export type ConverterStatistics = {
  Name: string;
  CachedStreamCount: number;
  Processes: ProcessStats[];
};

/** @see {isConvertersResponse} ts-auto-guard:type-guard */
export type ConvertersResponse = ConverterStatistics[];

/** @see {isProcessStderr} ts-auto-guard:type-guard */
export type ProcessStderr = {
  Pid: number;
  Stderr: string[];
};

export type PcapOverIPEndpoint = {
  Address: string;
  LastConnected: number;
  LastDisconnected: number;
  ReceivedPackets: number;
};

/** @see {isPcapOverIPResponse} ts-auto-guard:type-guard */
export type PcapOverIPResponse = PcapOverIPEndpoint[];

/** @see {isWebhooks} ts-auto-guard:type-guard */
export type Webhooks = string[];

/** @see {isTagInfo} ts-auto-guard:type-guard */
export type TagInfo = {
  Name: string;
  Definition: string;
  Color: string;
  MatchingCount: number;
  UncertainCount: number;
  Referenced: boolean;
  Converters: string[];
};

/** @see {isTagsResponse} ts-auto-guard:type-guard */
export type TagsResponse = TagInfo[];

type GraphData = {
  Tags: string[];
  Data: number[][];
};

/** @see {isGraphResponse} ts-auto-guard:type-guard */
export type GraphResponse = {
  Min: DateTimeString; // TODO: use moment
  Max: DateTimeString;
  Delta: number;
  Aspects: string[];
  Data: GraphData[];
};

export type CaptureSource = {
  Name: string;
  Interface: string;
  Ports: number[];
  Running: boolean;
  Packets: number;
  LastPacket: number | null;
  Error: string;
};
export type CaptureStatus = {
  Interfaces: string[];
  Sources: CaptureSource[];
  UploadError: string;
  LastUpload: number | null;
  PendingFiles: number;
};

export type FarmExportStatus = {
  Available: boolean;
  Valid?: boolean;
  Filename?: string;
  Error?: string;
};

const APIClient = {
  async getFarmExportStatus() {
    return (await client.get<FarmExportStatus>("/farm-export")).data;
  },
  async exportToFarm(Name: string, Code: string) {
    return (await client.post<FarmExportStatus>("/farm-export", { Name, Code }))
      .data;
  },
  async validateFarmExploit(Name: string, Code: string) {
    return (
      await client.post<FarmExportStatus>("/farm-export/validate", {
        Name,
        Code,
      })
    ).data;
  },
  async getCaptureStatus() {
    return (await client.get<CaptureStatus>("/capture/sources")).data;
  },
  async startCapture(Name: string, Interface: string, Ports: number[]) {
    return (
      await client.post<CaptureStatus>("/capture/sources", {
        Name,
        Interface,
        Ports,
      })
    ).data;
  },
  async stopCapture(Name: string) {
    return (
      await client.delete<CaptureStatus>("/capture/sources", { data: { Name } })
    ).data;
  },
  async searchChainStreams(
    stream: Stream,
    page: number,
    grouping: "client-port" | "client-ip" = "client-ip",
  ) {
    const identity =
      grouping === "client-port"
        ? `chost:${stream.Client.Host} cport:${stream.Client.Port} shost:${stream.Server.Host} sport:${stream.Server.Port} protocol:${stream.Protocol.toLowerCase()}`
        : `chost:${stream.Client.Host}`;
    const response = await client.post(
      "/search.json",
      `@seed:id:${stream.ID} ${identity} ftime:"@seed:ftime@-31s:@seed:ftime@+31s" sort:ftime,id`,
      { params: { page } },
    );
    if (!isSearchResponse(response.data))
      throw new Error("Invalid chain search response");
    return response.data;
  },
  async searchStreams(query: string, page: number) {
    return this.performGuarded(
      "post",
      "/search.json",
      isSearchResponse,
      query,
      {
        page,
      },
    );
  },
  async getStream(streamId: number, converter: string) {
    return this.performGuarded(
      "get",
      `/stream/${streamId}.json`,
      isStreamData,
      null,
      {
        converter,
      },
    );
  },
  async getStatus() {
    return this.performGuarded("get", `/status.json`, isStatistics);
  },
  async getMainStderr() {
    return this.performGuarded("get", `/stderr`, isMainStderr);
  },
  async getConfig() {
    return this.performGuarded("get", `/config`, isConfig);
  },
  async updateConfig(config: Config) {
    return this.perform("post", `/config`, JSON.stringify(config), undefined);
  },
  async getPcaps() {
    return this.performGuarded("get", `/pcaps.json`, isPcapsResponse);
  },
  async getCleanupPreview(retentionMinutes: number) {
    return this.performGuarded("get", `/cleanup`, isCleanupResult, null, {
      retention: retentionMinutes,
    });
  },
  async cleanup(retentionMinutes: number) {
    return this.performGuarded(
      "post",
      `/cleanup`,
      isCleanupResult,
      JSON.stringify({ RetentionMinutes: retentionMinutes, Confirm: true }),
    );
  },
  async uploadPcap(
    file: File,
    filename: string,
    pcapPassword?: string,
    onProgress?: (percent: number) => void,
  ) {
    const url = `/upload/${encodeURIComponent(filename)}`;
    let auth: AxiosBasicCredentials | undefined = undefined;
    if (pcapPassword) {
      auth = { username: "pcap", password: pcapPassword };
    }
    return this.perform("post", url, file, undefined, {
      auth,
      baseURL: "/",
      headers: { "Content-Type": "application/octet-stream" },
      onUploadProgress: (progressEvent: AxiosProgressEvent) => {
        if (onProgress && progressEvent.total) {
          const percentCompleted = Math.round(
            (progressEvent.loaded * 100) / progressEvent.total,
          );
          onProgress(percentCompleted);
        }
      },
    });
  },
  async getPcapOverIPEndpoints() {
    return this.performGuarded("get", `/pcap-over-ip`, isPcapOverIPResponse);
  },
  async addPcapOverIPEndpoint(address: string) {
    return this.perform("put", `/pcap-over-ip`, null, { address });
  },
  async delPcapOverIPEndpoint(address: string) {
    return this.perform("delete", `/pcap-over-ip`, null, { address });
  },
  async getWebhooks() {
    return this.performGuarded("get", "/webhooks", isWebhooks);
  },
  async addWebhook(url: string) {
    return this.perform("put", "/webhooks", null, { url });
  },
  async delWebhook(url: string) {
    return this.perform("delete", "/webhooks", null, { url });
  },
  async getConverters() {
    return this.performGuarded("get", `/converters`, isConvertersResponse);
  },
  async getConverterStderrs(converter: string, pid: number) {
    return this.performGuarded(
      "get",
      `/converters/stderr/${converter}/${pid}`,
      isProcessStderr,
    );
  },
  async resetConverter(converter: string) {
    return this.perform("delete", `/converters/${converter}`);
  },
  async getTags() {
    return this.performGuarded("get", `/tags`, isTagsResponse);
  },
  async addTag(name: string, query: string, color: string) {
    return this.perform("put", `/tags`, query, { name, color });
  },
  async delTag(name: string) {
    return this.perform("delete", `/tags`, null, { name });
  },
  async changeTagColor(name: string, color: string) {
    const params = new URLSearchParams();
    params.append("name", name);
    params.append("method", "change_color");
    params.append("color", color);
    return this.perform("patch", `/tags`, null, params);
  },
  async changeTagDefinition(name: string, definition: string) {
    const params = new URLSearchParams();
    params.append("name", name);
    params.append("method", "change_query");
    params.append("query", definition);
    return this.perform("patch", `/tags`, null, params);
  },
  async changeTagName(name: string, newName: string) {
    const params = new URLSearchParams();
    params.append("name", name);
    params.append("method", "change_name");
    params.append("new_name", newName);
    return this.perform("patch", `/tags`, null, params);
  },
  async getGraph(
    delta: string,
    aspects: string[],
    tags: string[],
    query: string,
  ) {
    const params = new URLSearchParams();
    params.append("delta", delta);
    for (const a of aspects) {
      params.append("aspect", a);
    }
    for (const t of tags) {
      params.append("tag", t);
    }
    if (query) {
      params.append("query", query);
    }
    return this.performGuarded(
      "get",
      "/graph.json",
      isGraphResponse,
      null,
      params,
    );
  },
  async markTagNew(name: string, streams: number[], color: string) {
    if (streams.length == 0) streams = [-1];
    return this.addTag(name, `id:${streams.join(",")}`, color);
  },
  async converterTagSet(tagName: string, converters: string[]) {
    const params = new URLSearchParams();
    params.append("name", tagName);
    params.append("method", "converter_set");
    for (const c of converters) {
      params.append("converters", c);
    }
    return this.perform("patch", `/tags`, null, params);
  },
  async markTagAdd(name: string, streams: number[]) {
    const params = new URLSearchParams();
    params.append("name", name);
    params.append("method", "mark_add");
    for (const s of streams) {
      params.append("stream", s.toString());
    }
    return this.perform("patch", `/tags`, null, params);
  },
  async markTagDel(name: string, streams: number[]) {
    const params = new URLSearchParams();
    params.append("name", name);
    params.append("method", "mark_del");
    for (const s of streams) {
      params.append("stream", s.toString());
    }
    return this.perform("patch", `/tags`, null, params);
  },

  _abort: null as null | (() => void),
  async perform(
    method: string,
    resource: string,
    data?: string | File | null,
    params?: object | URLSearchParams,
    config?: AxiosRequestConfig,
  ) {
    let signal: AbortSignal | undefined;
    if (resource == "/search.json" || resource == "/graph.json") {
      this._abort?.();
      const controller = new AbortController();
      this._abort = controller.abort.bind(controller);
      signal = controller.signal;
    }

    return client.request({
      method,
      url: resource,
      data,
      params,
      signal,
      ...config,
    });
  },
  async performGuarded<ResponseData>(
    method: string,
    resource: string,
    guard: (obj: unknown) => obj is ResponseData,
    data?: string | null,
    params?: object | URLSearchParams,
  ) {
    const response = await this.perform(method, resource, data, params);
    if (guard(response.data)) {
      return response.data;
    }
    throw new Error("Unexpected response, types mismatch");
  },
};

export default APIClient;
