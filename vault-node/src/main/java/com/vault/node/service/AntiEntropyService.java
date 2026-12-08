package com.vault.node.service;

import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.Replica;
import com.vault.node.repair.MerkleTree;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ReplicaRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

@Service
@Slf4j
public class AntiEntropyService {

    private final ReplicaRepository replicaRepository;
    private final NodeRegistryService nodeRegistryService;
    private final LocalStorageService localStorageService;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;

    public AntiEntropyService(
            ReplicaRepository replicaRepository,
            NodeRegistryService nodeRegistryService,
            LocalStorageService localStorageService) {
        this(replicaRepository, nodeRegistryService, localStorageService, null);
    }

    @Autowired
    public AntiEntropyService(
            ReplicaRepository replicaRepository,
            NodeRegistryService nodeRegistryService,
            LocalStorageService localStorageService,
            ObjectChunkReplicaRepository objectChunkReplicaRepository) {
        this.replicaRepository = replicaRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.localStorageService = localStorageService;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
    }

    // Run every hour
    @Scheduled(fixedDelayString = "${vault.repair.anti-entropy-interval-ms:3600000}")
    public void sync() {
        log.info("Starting Anti-Entropy sync towards metadata truth...");

        UUID selfId = nodeRegistryService.getSelfNodeId();
        List<Replica> expectedReplicas = replicaRepository.findLatestByNodeId(selfId);
        List<String> expectedHashes = new ArrayList<>();
        for (Replica r : expectedReplicas) {
            expectedHashes.add(r.getChecksumSha256());
        }
        if (objectChunkReplicaRepository != null) {
            for (ObjectChunkReplica cr : objectChunkReplicaRepository.findByNodeId(selfId)) {
                expectedHashes.add(cr.getChecksumSha256());
            }
        }
        Collections.sort(expectedHashes);

        MerkleTree expectedTree = new MerkleTree(expectedHashes);
        List<Path> localFiles = localStorageService.listAllDataFiles();

        log.info("Anti-entropy diagnostic check: Expected {} DB replicas/chunks, found {} files on disk. (Expected root: {})",
                expectedHashes.size(), localFiles.size(), expectedTree.getRootHash());
    }
}
