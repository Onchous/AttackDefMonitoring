import APIClient, {
  type Result,
  type Stream,
  type StreamData,
} from "@/apiClient";
import { groupChains, type ChainGrouping } from "./chains";
const MAX_PAGES = 50;
const MAX_CHAIN_WINDOWS = 20;

export async function clientStreams(
  stream: Stream,
  grouping: "client-port" | "client-ip",
): Promise<Result[]> {
  if (
    !/^[0-9a-fA-F:.]+$/.test(stream.Client.Host) ||
    !/^[0-9a-fA-F:.]+$/.test(stream.Server.Host)
  )
    throw new Error("Invalid stream address");
  if (
    !Number.isInteger(stream.Client.Port) ||
    stream.Client.Port < 1 ||
    stream.Client.Port > 65535 ||
    !Number.isInteger(stream.Server.Port) ||
    stream.Server.Port < 1 ||
    stream.Server.Port > 65535
  )
    throw new Error("Invalid stream port");
  if (!/^(?:TCP|UDP|SCTP)$/i.test(stream.Protocol))
    throw new Error("Invalid stream protocol");
  const all: Result[] = [];
  for (let page = 0; page < MAX_PAGES; page++) {
    const result = await APIClient.searchChainStreams(stream, page, grouping);
    if ("Error" in result) throw new Error(result.Error);
    all.push(...result.Results);
    if (!result.MoreResults) break;
    if (!result.Results.length) throw new Error("Empty page in chain search");
    if (page === MAX_PAGES - 1)
      throw new Error("Too many events in the 62-second chain window");
  }
  return all;
}

/**
 * Follow a one-second client-IP chain across the edges of each bounded search
 * window. Endpoint windows are fetched until both sides end at a real gap.
 */
export async function completeChainStreams(
  stream: Stream,
  grouping: ChainGrouping = "client-port",
): Promise<Result[]> {
  if (grouping === "connection") return [{ Stream: stream, Tags: [] }];
  if (grouping === "cookie")
    throw new Error("Cookie chains require explicit stream IDs");

  const merged = new Map<number, Result>();
  const fetchedAnchors = new Set<number>();
  let anchors: Stream[] = [stream];
  let windows = 0;

  while (anchors.length) {
    if (windows + anchors.length > MAX_CHAIN_WINDOWS)
      throw new Error("Chain exceeds the 20-window safety limit");
    windows += anchors.length;
    const batches = await Promise.all(
      anchors.map((anchor) => clientStreams(anchor, grouping)),
    );
    for (const anchor of anchors) fetchedAnchors.add(anchor.ID);
    for (const result of batches.flat()) merged.set(result.Stream.ID, result);
    if (!merged.has(stream.ID))
      merged.set(stream.ID, { Stream: stream, Tags: [] });

    const chain = groupChains([...merged.values()], grouping).find(
      (candidate) =>
        candidate.streams.some((result) => result.Stream.ID === stream.ID),
    );
    if (!chain) throw new Error("Цепочка не найдена; обновите результаты");

    const endpoints = [
      chain.streams[0]?.Stream,
      chain.streams[chain.streams.length - 1]?.Stream,
    ].filter((candidate): candidate is Stream => candidate !== undefined);
    anchors = endpoints.filter(
      (candidate, index) =>
        !fetchedAnchors.has(candidate.ID) &&
        endpoints.findIndex((item) => item.ID === candidate.ID) === index,
    );
    if (!anchors.length) return chain.streams;
  }
  throw new Error("Цепочка не найдена; обновите результаты");
}

export async function loadChain(
  seed: StreamData,
  grouping: ChainGrouping = "client-port",
  cookieStreamIds: readonly number[] = [],
): Promise<StreamData[]> {
  if (grouping === "connection") return [seed];
  if (grouping === "cookie") {
    const ids = [...new Set(cookieStreamIds)]
      .filter((id) => Number.isSafeInteger(id) && id > 0)
      .slice(0, 200);
    if (!ids.includes(seed.Stream.ID)) ids.push(seed.Stream.ID);
    const data: StreamData[] = [];
    for (let index = 0; index < ids.length; index += 6) {
      data.push(
        ...(await Promise.all(
          ids
            .slice(index, index + 6)
            .map((id) =>
              id === seed.Stream.ID
                ? Promise.resolve(seed)
                : APIClient.getStream(id, "none"),
            ),
        )),
      );
    }
    return data.sort(
      (left, right) =>
        Date.parse(left.Stream.FirstPacket) -
          Date.parse(right.Stream.FirstPacket) ||
        left.Stream.ID - right.Stream.ID,
    );
  }

  const results = await completeChainStreams(seed.Stream, grouping);
  if (!results.some((item) => item.Stream.ID === seed.Stream.ID))
    results.push({ Stream: seed.Stream, Tags: seed.Tags });
  const groups = groupChains(results, grouping);
  const chain = groups.find((c) =>
    c.streams.some((s) => s.Stream.ID === seed.Stream.ID),
  );
  if (!chain) throw new Error("Цепочка не найдена; обновите результаты");
  const data: StreamData[] = [];
  for (let i = 0; i < chain.streams.length; i += 6) {
    data.push(
      ...(await Promise.all(
        chain.streams
          .slice(i, i + 6)
          .map((result) => APIClient.getStream(result.Stream.ID, "none")),
      )),
    );
  }
  return data;
}
