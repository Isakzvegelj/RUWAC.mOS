import AppKit
import SwiftUI

struct FilesWorkspace: View {
    let machine: Machine
    @State private var directory: RemoteDirectory?
    @State private var path = "~"
    @State private var request = FileRequest(path: "~")
    @State private var issue: String?
    @State private var loading = true
    @State private var transfer = false
    @State private var transferIssue: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Parent Directory", systemImage: "arrow.up") {
                    if let directory { request = FileRequest(path: directory.parent) }
                }.labelStyle(.iconOnly).disabled(directory == nil || directory?.path == directory?.parent)
                TextField("Remote directory", text: $path).onSubmit { request = FileRequest(path: path) }
                Button("Go") { request = FileRequest(path: path) }
            }.padding(12)
            Divider()
            contents
            if transfer { ProgressView("Downloading…").padding(8) }
        }
        .task(id: request) {
            issue = nil
            loading = true
            do {
                let value = try await RemoteFiles(machine: machine).list(request.path)
                try Task.checkCancellation()
                directory = value
                path = value.path
            } catch where !Task.isCancelled { issue = error.localizedDescription }
            catch { return }
            loading = false
        }
        .alert("Download Failed", isPresented: Binding(get: { transferIssue != nil }, set: { if !$0 { transferIssue = nil } })) {
            Button("OK") { transferIssue = nil }
        } message: { Text(transferIssue ?? "") }
    }

    @ViewBuilder private var contents: some View {
        if loading {
            ProgressView("Loading directory…").frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let issue {
            StatusPanel(title: "Directory Unavailable", message: issue) { request = FileRequest(path: path) }
        } else if let directory {
            if directory.entries.isEmpty { ContentUnavailableView("Empty Directory", systemImage: "folder") }
            else { List(directory.entries) { entry in fileRow(entry, in: directory) } }
            if directory.truncated {
                Text("Showing the first 1,000 entries.").font(.caption).foregroundStyle(.secondary).padding(8)
            }
        }
    }

    private func fileRow(_ entry: RemoteFile, in directory: RemoteDirectory) -> some View {
        HStack {
            Label(entry.name, systemImage: entry.directory ? "folder" : entry.link ? "link" : "doc")
            Spacer()
            if let size = entry.size {
                Text(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)).foregroundStyle(.secondary)
            }
            if entry.directory {
                Button("Open") { request = FileRequest(path: directory.appending(entry.name)) }
            } else if entry.size != nil {
                Button("Download", systemImage: "arrow.down.circle") { download(entry, in: directory) }
                    .labelStyle(.iconOnly).help("Download \(entry.name)").disabled(transfer)
            }
        }
    }

    private func download(_ entry: RemoteFile, in directory: RemoteDirectory) {
        guard !transfer else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = entry.name
        panel.begin { response in
            guard response == .OK, let target = panel.url else { return }
            transfer = true
            Task {
                defer { transfer = false }
                do {
                    let bytes = try await RemoteFiles(machine: machine).download(directory.appending(entry.name))
                    try bytes.write(to: target, options: .atomic)
                } catch { transferIssue = error.localizedDescription }
            }
        }
    }
}

private struct FileRequest: Hashable { let path: String; let id = UUID() }
