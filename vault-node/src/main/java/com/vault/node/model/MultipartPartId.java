package com.vault.node.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class MultipartPartId implements Serializable {
    private String uploadId;
    private Integer partNumber;
}
