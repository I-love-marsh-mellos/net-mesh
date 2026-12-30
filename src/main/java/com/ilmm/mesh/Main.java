package com.ilmm.mesh;

import com.ilmm.tunnel.ArgParser;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class Main {
    public static void main(String[] a) throws Exception {
        ArgParser args = new ArgParser(a);

        String type = args.getFlag("type");
        if (type == null) {
            System.err.println("Missing --type flag");
            return;
        }

        Path path;

        String conf = args.getFlag("conf");
        if (conf == null) {
            System.err.println("Missing --conf flag");
            return;
        }

        path = Paths.get(conf);

        if (!Files.exists(path)) {
            System.err.println(path + " directory does not exist");
            return;
        }

        if (!Files.isDirectory(path)) {
            System.err.println(path + " is not a directory");
            return;
        }

        if (type.equals("control-plane")) {
            AuthorityServer.main(a);
            return;
        }

        if (type.equals("node")) {
            NodeClient.main(a);
            return;
        }

        System.err.println("Unknown type '" + type + "'");
    }
}