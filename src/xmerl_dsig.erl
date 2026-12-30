%% -*- coding: utf-8 -*-
%%
%% esaml - SAML for erlang
%%
%% Copyright (c) 2013, Alex Wilson and the University of Queensland
%% All rights reserved.
%%
%% Distributed subject to the terms of the 2-clause BSD license, see
%% the LICENSE file in the root of the distribution.

%% @doc XML digital signatures for xmerl
%%
%% Functions for performing XML digital signature generation and
%% verification, as specified at http://www.w3.org/TR/xmldsig-core/ .
%%
%% These routines work on xmerl data structures (see the xmerl user guide
%% for details).
%%
%% Currently only RSA + SHA1|SHA256 signatures are supported, in the typical
%% enveloped mode.
-module(xmerl_dsig).

-export([verify/1, verify/2, sign/3, strip/1, digest/1]).

-ifdef(TEST).
-export([sign/4]).
-endif.

-include_lib("xmerl/include/xmerl.hrl").
-include_lib("public_key/include/public_key.hrl").

-type xml_thing() :: #xmlDocument{} | #xmlElement{} | #xmlAttribute{} | #xmlPI{} | #xmlText{} | #xmlComment{}.
-type sig_method() :: rsa_sha1 | rsa_sha256.
-type sig_method_uri() :: string().
-type fingerprint() :: binary() | {md5 | sha | sha256 | sha384 | sha512, binary()}.

%% @doc Returns an xmlelement without any ds:Signature elements that are inside it.
-spec strip(Element :: #xmlElement{} | #xmlDocument{}) -> #xmlElement{}.
strip(#xmlDocument{content = Kids} = Doc) ->
    NewKids = [if (element(1,K) =:= xmlElement) -> strip(K); true -> K end || K <- Kids],
    Doc#xmlDocument{content = NewKids};

strip(#xmlElement{content = Kids} = Elem) ->
    NewKids = lists:filter(fun(Kid) ->
        case Kid of
            #xmlElement{} ->
                case xmerl_c14n:canon_name(Kid) of
                    "http://www.w3.org/2000/09/xmldsig#Signature" -> false;
                    _ -> true
                end;
            _ -> true  % Keep non-element nodes (text, comments, etc.)
        end
    end, Kids),
    Elem#xmlElement{content = NewKids}.

%% @doc Signs the given XML element by creating a ds:Signature element within it, returning
%%      the element with the signature added.
%%
%% Don't use "ds" as a namespace prefix in the envelope document, or things will go baaaad.
-spec sign(Element :: #xmlElement{}, PrivateKey :: #'RSAPrivateKey'{}, CertBin :: binary()) -> #xmlElement{}.
sign(ElementIn, PrivateKey = #'RSAPrivateKey'{}, CertBin) when is_binary(CertBin) ->
    sign(ElementIn, PrivateKey, CertBin, "http://www.w3.org/2000/09/xmldsig#rsa-sha1").

-spec sign(Element :: #xmlElement{}, PrivateKey :: #'RSAPrivateKey'{}, CertBin :: binary(), SignatureMethod :: sig_method() | sig_method_uri()) -> #xmlElement{}.
sign(ElementIn, PrivateKey = #'RSAPrivateKey'{}, CertBin, SigMethod) when is_binary(CertBin) ->
    % get rid of any previous signature
    ElementStrip = strip(ElementIn),

    % make sure the root element has an ID... if it doesn't yet, add one
    {Element, Id} = case lists:keyfind('ID', 2, ElementStrip#xmlElement.attributes) of
        #xmlAttribute{value = CapId} -> {ElementStrip, CapId};
        _ ->
            case lists:keyfind('id', 2, ElementStrip#xmlElement.attributes) of
                #xmlAttribute{value = LowId} -> {ElementStrip, LowId};
                _ ->
                    NewElemWithID = #xmlElement{attributes = NewAttrs} = esaml_util:add_xml_id(ElementStrip),
                    #xmlAttribute{value = NewId} = lists:keyfind('ID', 2, NewAttrs),
                    {NewElemWithID, NewId}
            end
    end,

    {HashFunction, DigestMethod, SignatureMethodAlgorithm} = signature_props(SigMethod),

    % first we need the digest, to generate our SignedInfo element
    CanonXml = xmerl_c14n:c14n(Element),
    DigestValue = base64:encode_to_string(
        crypto:hash(HashFunction, unicode:characters_to_binary(CanonXml, unicode, utf8))),

    Ns = #xmlNamespace{nodes = [{"ds", 'http://www.w3.org/2000/09/xmldsig#'}]},
    SigInfo = esaml_util:build_nsinfo(Ns, #xmlElement{
        name = 'ds:SignedInfo',
        content = [
            #xmlElement{name = 'ds:CanonicalizationMethod',
                attributes = [#xmlAttribute{name = 'Algorithm', value = "http://www.w3.org/2001/10/xml-exc-c14n#"}]},
            #xmlElement{name = 'ds:SignatureMethod',
                attributes = [#xmlAttribute{name = 'Algorithm', value = SignatureMethodAlgorithm}]},
            #xmlElement{name = 'ds:Reference',
                attributes = [#xmlAttribute{name = 'URI', value = lists:flatten(["#" | Id])}],
                content = [
                    #xmlElement{name = 'ds:Transforms', content = [
                        #xmlElement{name = 'ds:Transform',
                            attributes = [#xmlAttribute{name = 'Algorithm', value = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"}]},
                        #xmlElement{name = 'ds:Transform',
                            attributes = [#xmlAttribute{name = 'Algorithm', value = "http://www.w3.org/2001/10/xml-exc-c14n#"}]}]},
                    #xmlElement{name = 'ds:DigestMethod',
                        attributes = [#xmlAttribute{name = 'Algorithm', value = DigestMethod}]},
                    #xmlElement{name = 'ds:DigestValue',
                        content = [#xmlText{value = DigestValue}]}
                ]}
        ]
    }),

    % now we sign the SignedInfo element...
    SigInfoCanon = xmerl_c14n:c14n(SigInfo),
    Data = unicode:characters_to_binary(SigInfoCanon, unicode, utf8),

    Signature = public_key:sign(Data, HashFunction, PrivateKey),
    Sig64 = base64:encode_to_string(Signature),
    Cert64 = base64:encode_to_string(CertBin),

    % and wrap it all up with the signature and certificate
    SigElem = esaml_util:build_nsinfo(Ns, #xmlElement{
        name = 'ds:Signature',
        attributes = [#xmlAttribute{name = 'xmlns:ds', value = "http://www.w3.org/2000/09/xmldsig#"}],
        content = [
            SigInfo,
            #xmlElement{name = 'ds:SignatureValue', content = [#xmlText{value = Sig64}]},
            #xmlElement{name = 'ds:KeyInfo', content = [
                #xmlElement{name = 'ds:X509Data', content = [
                    #xmlElement{name = 'ds:X509Certificate', content = [#xmlText{value = Cert64} ]}]}]}
        ]
    }),

    % Insert Signature after Issuer element (SAML schema requires Issuer before Signature)
    NewContent = insert_signature_after_issuer(SigElem, Element#xmlElement.content),
    Element#xmlElement{content = NewContent}.

%% @private
%% @doc Inserts Signature element after the Issuer element per SAML schema requirements.
%% SAML 2.0 schema defines element order as: Issuer, Signature, Extensions, ...
%% If no Issuer is found, prepends the Signature (fallback for non-SAML use).
insert_signature_after_issuer(SigElem, Content) ->
    insert_signature_after_issuer(SigElem, Content, []).

insert_signature_after_issuer(SigElem, [], Acc) ->
    % No Issuer found, prepend Signature (fallback)
    [SigElem | lists:reverse(Acc)];
insert_signature_after_issuer(SigElem, [Elem = #xmlElement{name = Name} | Rest], Acc) ->
    case is_issuer_element(Name) of
        true ->
            % Found Issuer, insert Signature right after it
            lists:reverse(Acc) ++ [Elem, SigElem | Rest];
        false ->
            insert_signature_after_issuer(SigElem, Rest, [Elem | Acc])
    end;
insert_signature_after_issuer(SigElem, [Other | Rest], Acc) ->
    insert_signature_after_issuer(SigElem, Rest, [Other | Acc]).

%% @private
%% @doc Checks if element name is an Issuer element (with or without namespace prefix).
is_issuer_element('saml:Issuer') -> true;
is_issuer_element('Issuer') -> true;
is_issuer_element(Name) when is_atom(Name) ->
    case atom_to_list(Name) of
        "Issuer" -> true;
        _ ->
            % Handle any namespace prefix (e.g., 'saml2:Issuer')
            case lists:reverse(atom_to_list(Name)) of
                "reussI:" ++ _ -> true;  % ends with :Issuer (reversed)
                _ -> false
            end
    end;
is_issuer_element(_) -> false.

%% @doc Returns the canonical digest of an (optionally signed) element
%%
%% Strips any XML digital signatures and applies any relevant InclusiveNamespaces
%% before generating the digest.
-spec digest(Element :: #xmlElement{}) -> binary().
digest(Element) -> digest(Element, sha).

-spec digest(Element :: #xmlElement{}, HashFunction :: sha | sha256) -> binary().
digest(Element, HashFunction) ->
    DsNs = [{"ds", 'http://www.w3.org/2000/09/xmldsig#'},
        {"ec", 'http://www.w3.org/2001/10/xml-exc-c14n#'}],

    Txs = xmerl_xpath:string("ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms/ds:Transform[@Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#']", Element, [{namespace, DsNs}]),
    InclNs = case Txs of
        [C14nTx = #xmlElement{}] ->
            case xmerl_xpath:string("ec:InclusiveNamespaces/@PrefixList", C14nTx, [{namespace, DsNs}]) of
                [] -> [];
                [#xmlAttribute{value = NsList}] -> string:tokens(NsList, " ,")
            end;
        _ -> []
    end,

    CanonXml = xmerl_c14n:c14n(strip(Element), false, InclNs),
    CanonXmlUtf8 = unicode:characters_to_binary(CanonXml, unicode, utf8),
    crypto:hash(HashFunction, CanonXmlUtf8).

%% @doc Verifies an XML digital signature on the given element.
%%
%% Fingerprints is a list of valid cert fingerprints that can be
%% accepted. Each fingerprint must be a cryptographic HASH of the certificate,
%% not the certificate itself.
%%
%% Supported fingerprint formats:
%% - Raw binary hash: `<<198,86,10,...>>` (16 bytes for MD5, 20 for SHA-1, 32 for SHA-256, 48 for SHA-384, 64 for SHA-512)
%% - Tagged hash: `{md5, <<...>>}`, `{sha, <<...>>}`, `{sha256, <<...>>}`, `{sha384, <<...>>}`, or `{sha512, <<...>>}`
%%
%% The function only computes hashes for algorithms present in the Fingerprints list,
%% minimizing unnecessary cryptographic operations.
%%
%% To compute a fingerprint from a certificate:
%% ```
%% CertBin = base64:decode(CertificateFromXML),
%% Fingerprint = crypto:hash(sha256, CertBin).
%% '''
%%
%% Will throw badmatch errors if you give it XML that is not signed
%% according to the xml-dsig spec. If you're using something other
%% than rsa+sha1 or sha256 this will asplode. Don't say I didn't warn you.
-spec verify(Element :: #xmlElement{}, Fingerprints :: [fingerprint()]) -> ok | {error, bad_digest | bad_signature | cert_not_accepted}.
verify(Element, Fingerprints) ->
    DsNs = [{"ds", 'http://www.w3.org/2000/09/xmldsig#'},
        {"ec", 'http://www.w3.org/2001/10/xml-exc-c14n#'}],

    [#xmlAttribute{value = SignatureMethodAlgorithm}] = xmerl_xpath:string("ds:Signature/ds:SignedInfo/ds:SignatureMethod/@Algorithm", Element, [{namespace, DsNs}]),
    {HashFunction, _, _} = signature_props(SignatureMethodAlgorithm),

    [#xmlAttribute{value = "http://www.w3.org/2001/10/xml-exc-c14n#"}] = xmerl_xpath:string("ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm", Element, [{namespace, DsNs}]),
    [#xmlAttribute{value = SignatureMethodAlgorithm}] = xmerl_xpath:string("ds:Signature/ds:SignedInfo/ds:SignatureMethod/@Algorithm", Element, [{namespace, DsNs}]),
    [C14nTx = #xmlElement{}] = xmerl_xpath:string("ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms/ds:Transform[@Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#']", Element, [{namespace, DsNs}]),
    InclNs = case xmerl_xpath:string("ec:InclusiveNamespaces/@PrefixList", C14nTx, [{namespace, DsNs}]) of
        [] -> [];
        [#xmlAttribute{value = NsList}] -> string:tokens(NsList, " ,")
    end,

    CanonXml = xmerl_c14n:c14n(strip(Element), false, InclNs),
    CanonXmlUtf8 = unicode:characters_to_binary(CanonXml, unicode, utf8),
    CanonSha = crypto:hash(HashFunction, CanonXmlUtf8),

    [#xmlText{value = Sha64}] = xmerl_xpath:string("ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestValue/text()", Element, [{namespace, DsNs}]),
    CanonSha2 = base64:decode(Sha64),

    if not (CanonSha =:= CanonSha2) ->
        {error, bad_digest};

    true ->
        [SigInfo] = xmerl_xpath:string("ds:Signature/ds:SignedInfo", Element, [{namespace, DsNs}]),
        SigInfoCanon = xmerl_c14n:c14n(SigInfo),
        Data = unicode:characters_to_binary(SigInfoCanon, unicode, utf8),

        [#xmlText{value = Sig64}] = xmerl_xpath:string("ds:Signature//ds:SignatureValue/text()", Element, [{namespace, DsNs}]),
        Sig = base64:decode(Sig64),

        [#xmlText{value = Cert64}] = xmerl_xpath:string("ds:Signature//ds:X509Certificate/text()", Element, [{namespace, DsNs}]),
        CertBin = base64:decode(Cert64),

        Cert = public_key:pkix_decode_cert(CertBin, plain),
        KeyBin = Cert#'Certificate'.tbsCertificate#'TBSCertificate'.subjectPublicKeyInfo#'SubjectPublicKeyInfo'.subjectPublicKey,
        Key = public_key:pem_entry_decode({'RSAPublicKey', KeyBin, not_encrypted}),

        case public_key:verify(Data, HashFunction, Sig, Key) of
            true ->
                verify_fingerprints(Fingerprints, CertBin);
            false ->
                {error, bad_signature}
        end
    end.

%% @doc Verifies an XML digital signature, trusting any valid certificate.
%%
%% This is really not recommended for production use, but it's handy in
%% testing/development.
-spec verify(Element :: xml_thing()) -> ok | {error, bad_digest | bad_signature | cert_not_accepted}.
verify(Element) ->
    verify(Element, any).

-spec signature_props(atom() | string()) -> {HashFunction :: atom(), DigestMethodUrl :: string(), SignatureMethodUrl :: string()}.
signature_props("http://www.w3.org/2000/09/xmldsig#rsa-sha1") ->
    signature_props(rsa_sha1);
signature_props(rsa_sha1) ->
    HashFunction = sha,
    DigestMethod = "http://www.w3.org/2000/09/xmldsig#sha1",
    Url = "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    {HashFunction, DigestMethod, Url};
signature_props("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256") ->
    signature_props(rsa_sha256);
signature_props(rsa_sha256) ->
    HashFunction = sha256,
    DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256",
    Url = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    {HashFunction, DigestMethod, Url}.

%% @private
%% @doc Verifies that the certificate matches one of the trusted fingerprints.
%%
%% This function:
%% 1. Determines which hash algorithms are needed based on the fingerprints list
%% 2. Computes only those certificate hashes (optimization)
%% 3. Checks if any computed hash matches the trusted fingerprints
-spec verify_fingerprints([fingerprint()] | any | [], binary()) -> ok | {error, cert_not_accepted}.
verify_fingerprints(any, _CertBin) ->
    ok;
verify_fingerprints([], _CertBin) ->
    ok;
verify_fingerprints(Fingerprints, CertBin) ->
    % Determine which hash algorithms we need based on Fingerprints
    NeededAlgos = lists:usort(lists:flatmap(fun
        ({Algo, _Hash}) when is_atom(Algo) ->
            % Tagged fingerprint: we know the exact algorithm
            [Algo];
        (BinHash) when is_binary(BinHash) ->
            % Raw binary: determine possible algorithms based on size
            case byte_size(BinHash) of
                16 -> [md5];
                20 -> [sha];      % SHA-1
                32 -> [sha256];
                48 -> [sha384];
                64 -> [sha512];
                _  -> []
            end
    end, Fingerprints)),

    % Compute only the hashes we actually need
    CertHashes = lists:flatmap(fun(Algo) ->
        Hash = crypto:hash(Algo, CertBin),
        % Return both raw binary and tagged tuple format
        [Hash, {Algo, Hash}]
    end, NeededAlgos),

    % Check if any computed hash matches the trusted fingerprints
    case lists:any(fun(X) -> lists:member(X, Fingerprints) end, CertHashes) of
        true -> ok;
        false -> {error, cert_not_accepted}
    end.
