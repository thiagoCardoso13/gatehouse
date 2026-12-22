package com.thiago.gatehouse;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

record Client(String id, String name, String secretHash, List<String> redirectUris,
              Set<String> scopes, Set<String> grantTypes) {

    boolean isPublic() {
        return secretHash == null;
    }

    static Set<String> words(String value) {
        Set<String> words = new LinkedHashSet<>();
        if (value != null) {
            Arrays.stream(value.split(" ")).filter(w -> !w.isEmpty()).forEach(words::add);
        }
        return words;
    }
}
