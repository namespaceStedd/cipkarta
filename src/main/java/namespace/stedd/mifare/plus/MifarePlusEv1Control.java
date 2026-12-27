package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.AuthenticationType;
import namespace.stedd.mifare.type.TclProtocol;
import namespace.stedd.mifare.type.UidMode;
import namespace.stedd.mifare.type.ValueTypeParameter;

import static namespace.stedd.mifare.plus.MifarePlusEv1Command.*;
import static namespace.stedd.mifare.type.DataProtection.Mode;

/**
 * Обмен данными с картой Mifare Plus EV1.
 * @author Namespace Stedd
 */
public class MifarePlusEv1Control extends CmdSystem {

    /**
     * Создание центра обмена данными с картой Mifare Plus EV1.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public MifarePlusEv1Control(MifareReader reader) {
        super(reader);
    }

    /**
     * Управление аутентификацией с ключом в команде.
     * @author Namespace Stedd
     * @param sl текущий уровень SL у сектора (0x00 - SL0, 0x01 - SL1, 0x03 - SL3)
     * @param tcl по какому протоколу выполнить команду (0x00: ISO14443-3; 0x01: ISO14443-4)
     * @param authType тип операции аутентификации:
     *                 <ul>
     *                     <li>0x01 – первичная</li>
     *                     <li>0x0F – последующая</li>
     *                     <li>0x00 – сброс аутентификации</li>
     *                 </ul>
     * @param keyType тип ключа для аутентификации
     * @param sectorNumber номер сектора для аутентификации
     * @param key ключ AES-128 для аутентификации
     * @param div данные диверсификации
     * @param pcdCap блок характеристик считывателя
     *               (бит 0 байта 0 хранит тип шифрованного обмена: 0 - EV0, 1 - EV1;
     *               остальные биты зарезервированы для будущего использования и могут иметь любые значения)
     * @return характеристика карты Mifare Plus EV1
     */
    public CardProperty authenticateDirect(SlType sl,
                                      TclProtocol tcl,
                                      AuthenticationType.MifarePlus authType,
                                      ValueTypeParameter keyType,
                                      int sectorNumber,
                                      byte[] key,
                                      byte[] div,
                                      byte[] pcdCap) {
        byte[] data = this.getData(MifarePlusEV1AuthenticateDirect, ExoCollection.mergeArrays(
                new byte[] { sl.getLevel(), tcl.getCode(), authType.getCode(), keyType.getParameterValue(), (byte) sectorNumber },
                key,
                ExoCollection.mergeArrays((byte) div.length, div),
                ExoCollection.mergeArrays((byte) pcdCap.length, ExoCollection.leadToLength(6, pcdCap))
        ));
        return CardProperty.of(data);
    }

    /**
     * Чтение данных.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип читаемого значения
     * @param sectorNumber номер сектора, в котором нужно производить чтение
     * @param blockNumber номер блока, с которого требуется начать считывание данных
     * @param blocksCount количество блоков данных, которое нужно прочитать (1..3)
     * @return прочитанный массив данных (1,2 или 3 блока)
     */
    public byte[] readData(Mode encryptionMode,
                            ValueTypeParameter valueType,
                            int sectorNumber,
                            int blockNumber,
                            int blocksCount) {
        return this.getDynamicDataOnly(
                MifarePlusEV1ReadData,
                encryptionMode.getValue(),
                valueType.getParameterValue(),
                (byte) sectorNumber, (byte) blockNumber,
                (byte) Math.clamp(blocksCount, 1, 3)
        );
    }

    /**
     * Вычитать подпись карты.
     * @author Namespace Stedd
     * @param tcl по какому протоколу выполнить команду (0x00: ISO14443-3; 0x01: ISO14443-4)
     * @return подпись проверки оригинальности ECC
     */
    public byte[] readSignature(TclProtocol tcl) {
        // 0x00 (зарезервировано)
        byte addr = 0x00;
        // Чтение подписи карты
        return this.getData(MifarePlusEV1ReadSignature, tcl.getCode(), addr);
    }

    /**
     * Смена типа идентификатора карты Mifare Classic EV1.
     * @author Namespace Stedd
     * @param uidType режим UID, в который переводится карта
     * @return успех смены
     */
    public boolean mfPersonalizeUid(UidMode uidType) {
        return this.applied(MifarePlusEV1MFPersonalizeUID, uidType.getCode());
    }

    /**
     * Конфигурация карты в SL1.
     * @author Namespace Stedd
     * @param tclDisable отключение T=CL для карты в режиме SL1: 0x00 или 0x01 - отключить
     * @return успех конфигурации
     */
    public boolean setConfigSl1(TclProtocol tclDisable) {
        return this.applied(MifarePlusEV1SetConfigSL1, tclDisable.getCode());
    }

    /**
     * Завершающий запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param iid идентификатор инсталляции
     * @param pcdCapL3 блок характеристик считывателя (пока отсутствует)
     * @return длина UID карты
     */
    public int virtualCardSupportLastIsoL3(byte[] iid, byte[] pcdCapL3) {
        byte info = this.getByte(MifarePlusEV1VirtualCardSupportLastISOL3, ExoCollection.mergeArrays(
                ExoCollection.leadToLength(16, iid),
                ExoCollection.leadToLength(4, pcdCapL3)
        ));
        return switch (info) {
            case (byte) 0x83 -> 4;
            case 0x03 -> 7;
            default -> 0;
        };
    }

    /**
     * Чтение версии карты.
     * @author Namespace Stedd
     * @return байты информации о карте
     */
    public byte[] getVersion() {
        return this.getData(MifarePlusEV1GetVersion);
    }

    /**
     * Управление аутентификацией.
     * @author Namespace Stedd
     * @param sl текущий уровень SL у сектора (0x00 - SL0, 0x01 - SL1, 0x03 - SL3)
     * @param tcl по какому протоколу выполнить команду (0x00: ISO14443-3; 0x01: ISO14443-4)
     * @param authType тип операции аутентификации:
     *                 <ul>
     *                     <li>0x01 – первичная</li>
     *                     <li>0x0F – последующая</li>
     *                     <li>0x00 – сброс аутентификации</li>
     *                 </ul>
     * @param keyType тип ключа для аутентификации
     * @param sectorNumber номер сектора для аутентификации
     * @param keyFlashAddress адрес ключа во flash-памяти считывателя для аутентификации
     * @param div данные диверсификации
     * @param pcdCap блок характеристик считывателя
     *               (бит 0 байта 0 хранит тип шифрованного обмена: 0 - EV0, 1 - EV1;
     *               остальные биты зарезервированы для будущего использования и могут иметь любые значения)
     * @return характеристика карты Mifare Plus EV1
     */
    public CardProperty authenticate(SlType sl,
                                TclProtocol tcl,
                                AuthenticationType.MifarePlus authType,
                                ValueTypeParameter keyType,
                                int sectorNumber,
                                int keyFlashAddress,
                                byte[] div,
                                byte[] pcdCap) {
        byte[] data = this.getData(MifarePlusEV1Authenticate, ExoCollection.mergeArrays(
                new byte[] { sl.getLevel(), tcl.getCode(), authType.getCode(), keyType.getParameterValue(), (byte) sectorNumber },
                ExoNumber.toByteArray((short) keyFlashAddress),
                ExoCollection.mergeArrays((byte) div.length, div),
                ExoCollection.mergeArrays((byte) pcdCap.length, ExoCollection.leadToLength(6, pcdCap))
        ));
        return CardProperty.of(data);
    }

    /**
     * Аутентификация переключения сектора.
     * @author Namespace Stedd
     * @param l1l3 0x01: L3SectorSwitch; 0x02: L1L3MixSectorSwitch
     * @param ssKeyNr адрес ключа Sector Switch Key во flash-памяти считывателя
     * @param sector номер переключаемого сектора считывателя
     * @param sKeyBNr адрес ключа B сектора во flash-памяти считывателя
     * @param diss вектор диверсификации для Sector Switch Key
     * @param disk вектор диверсификации для ключа B сектора
     * @return успех аутентификации
     */
    public boolean authenticateSectorSwitch(SlType l1l3, int ssKeyNr, int sector, int sKeyBNr, byte[] diss, byte[] disk) {
        return this.applied(MifarePlusEV1AuthenticateSectorSwitch, ExoCollection.mergeArrays(
                new byte[] { l1l3.getLevel() },
                ExoNumber.toByteArray((short) ssKeyNr),
                new byte[] { (byte) sector },
                ExoNumber.toByteArray((short) sKeyBNr),
                new byte[] { (byte) diss.length }, diss,
                new byte[] { (byte) disk.length }, disk
        ));
    }

    /**
     * Выбор карты ISO, внешняя аутентификация.
     * @author Namespace Stedd
     * @param encKeyNr адрес ключа VC Select ENC Key во flash-памяти считывателя
     * @param macKeyNr адрес ключа VC Select MAC Key во flash-памяти считывателя
     * @param iid Installation Identifier (DF Name или идентификатор приложения ISO)
     * @return данные виртуальной карты
     */
    public byte[] isoSelectExternalAuthenticate(int encKeyNr, int macKeyNr, byte[] iid) {
        return this.getData(MifarePlusEV1ISOSelectExternalAuthenticate, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) encKeyNr),
                ExoNumber.toByteArray((short) macKeyNr),
                new byte[] { (byte) iid.length }, iid
        ));
    }

    /**
     * Запись данных.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора для записи
     * @param blockNumber номер начального блока для записи
     * @param data записываемый массив данных (1,2 или 3 блока)
     * @return криптографическая подпись транзакции
     */
    public TransactionMac writeData(Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, /*int blocksCount, */byte[] data) {
        if (data.length <= 16) {
            data = ExoCollection.leadToLength(16, data);
        }
        else if (data.length <= 32) {
            data = ExoCollection.leadToLength(32, data);
        }
        else {
            data = ExoCollection.leadToLength(48, data);
        }
        byte[] tmac = this.getData(MifarePlusEV1WriteData, ExoCollection.mergeArrays(new byte[] {
                encryptionMode.getValue(),
                valueType.getParameterValue(),
                (byte) sectorNumber,
                (byte) blockNumber,
                (byte) (data.length / 16)
        }, data));
        return TransactionMac.of(tmac);
    }

    /**
     * Выбор карты ISO.
     * @author Namespace Stedd
     * @param encKeyNr адрес ключа VC Select ENC Key во flash-памяти считывателя
     * @param iid Installation Identifier (DF Name или идентификатор приложения ISO)
     * @return данные виртуальной карты
     */
    public byte[] isoSelect(int encKeyNr, byte[] iid) {
        return this.getDynamicDataOnly(MifarePlusEV1ISOSelect, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) encKeyNr),
                new byte[] { (byte) iid.length }, iid
        ));
    }

    /**
     * Запись данных персонализации в карту.
     * @author Namespace Stedd
     * @param tcl по какому протоколу выполнить команду (0x00: ISO14443-3; 0x01: ISO14443-4)
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора (используется при записи блока данных или ключа, относящегося к определённому сектору)
     * @param blockNumber номер начального блока
     * @param data данные для записи
     * @return успех записи
     */
    public boolean writePerso(TclProtocol tcl, ValueTypeParameter valueType, int sectorNumber, int blockNumber/*, int blocksCount*/, byte[] data) {
        if (data.length <= 16) {
            data = ExoCollection.leadToLength(16, data);
        }
        else if (data.length <= 32) {
            data = ExoCollection.leadToLength(32, data);
        }
        else {
            data = ExoCollection.leadToLength(48, data);
        }
        return this.applied(MifarePlusEV1WritePerso, ExoCollection.mergeArrays(new byte[] {
                tcl.getCode(),
                valueType.getParameterValue(),
                (byte) sectorNumber,
                (byte) blockNumber,
                (byte) (data.length / 16)
        }, data));
    }

    /**
     * Персонализация карты.
     * @author Namespace Stedd
     * @param options дополнительные опции команды:
     *                <ul>
     *                    <li>0x00 или 0x01 - переключить карту в режим SL1</li>
     *                    <li>0x03 - переключить карту в режим SL3</li>
     *                </ul>
     * @param tcl по какому протоколу выполнить команду (0x00: ISO14443-3; 0x01: ISO14443-4)
     * @return успех персонализации
     */
    public boolean commitPerso(SlType options, TclProtocol tcl) {
        // Зарезервированная команда подтверждения
        byte[] commit = new byte[] { 0x21, 0x43, 0x65, (byte) 0x87 };
        // Персонализация
        return this.applied(MifarePlusEV1CommitPerso, ExoCollection.mergeArrays(
                new byte[] { options.getLevel(), tcl.getCode() },
                commit
        ));
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными (0x00 - без защиты, 0x01 - MAC в ответе)
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value слагаемое, на которое увеличивается значение
     * @return успех прибавления
     */
    public boolean increment(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.applied(MifarePlusEV1Increment, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value)
        ));
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными (0x00 - без защиты, 0x01 - MAC в ответе)
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value вычитаемое, на которое уменьшается значение
     * @return успех вычитания
     */
    public boolean decrement(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.applied(MifarePlusEV1Decrement, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value)
        ));
    }

    /**
     * Запись данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными (0x00 - без защиты, 0x01 - MAC в ответе)
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return криптографическая подпись транзакции
     */
    public TransactionMac transfer(Mode encryptionMode, int destinationSectorNumber, int destinationBlockNumber) {
        return TransactionMac.of(this.getData(MifarePlusEV1Transfer, encryptionMode.getValue(), (byte) destinationSectorNumber, (byte) destinationBlockNumber));
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными (0x00 - без защиты, 0x01 - MAC в ответе)
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value слагаемое, на которое увеличивается значение
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return криптографическая подпись транзакции
     */
    public TransactionMac incrementTransfer(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value, int destinationSectorNumber, int destinationBlockNumber) {
        return TransactionMac.of(this.getData(MifarePlusEV1IncrementTransfer, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value),
                new byte[] { (byte) destinationSectorNumber, (byte) destinationBlockNumber }
        )));
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными (0x00 - без защиты, 0x01 - MAC в ответе)
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value вычитаемое, на которое уменьшается значение
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return криптографическая подпись транзакции
     */
    public TransactionMac decrementTransfer(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value, int destinationSectorNumber, int destinationBlockNumber) {
        return TransactionMac.of(this.getData(MifarePlusEV1DecrementTransfer, ExoCollection.mergeArrays(
                new byte[] { encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                ExoCollection.leadToLength(4, value),
                new byte[] { (byte) destinationSectorNumber, (byte) destinationBlockNumber }
        )));
    }

    /**
     * Запись данных блока значения в буфер переноса.
     * @author Namespace Stedd
     * @param encryptionMode режим защиты обмена данными (0x00 - без защиты, 0x01 - MAC в ответе)
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @return успех записи
     */
    public boolean restore(Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber) {
        return this.applied(MifarePlusEV1Restore, encryptionMode.getValue(), (byte) sourceSectorNumber, (byte) sourceBlockNumber);
    }

    /**
     * Установка идентификатора считывателя.
     * @author Namespace Stedd
     * @param sector номер сектора, где будет храниться идентификатор считывателя
     * @param block номер блока в секторе, где будет храниться идентификатор считывателя
     * @param tmacNr номер кластера TMAC в карте (1..4)
     * @param keyNr номер блока во флеш считывателя, где содержится ключ вычисления TMAC
     * @return расшифрованный идентификатор считывателя от предыдущей транзакции в ответе от карты
     */
    public byte[] commitReaderId(int sector, int block, int tmacNr, int keyNr) {
        return this.getData(MifarePlusEV1CommitReaderID, ExoCollection.mergeArrays(
                new byte[] { (byte) sector, (byte) block, (byte) Math.clamp(tmacNr, 1, 4) },
                ExoNumber.toByteArray((short) keyNr)
        ));
    }

    /**
     * Поиск релейной атаки.
     * @author Namespace Stedd
     * @param pcKeyNr адрес ключа Flash Proximity Check MAC Key (LSB) во flash-памяти считывателя
     * @return показатель отсутствия релейной атаки
     */
    public boolean proximityCheck(int pcKeyNr) {
        // 0x00: RndC задается в команде; 0x01: сгенерировать RndC
        byte genRndC = 0x01;
        // Сам поиск
        return this.proximityCheck(pcKeyNr, genRndC);
    }

    /**
     * Поиск релейной атаки.
     * @author Namespace Stedd
     * @param pcKeyNr адрес ключа Flash Proximity Check MAC Key (LSB) во flash-памяти считывателя
     * @param rndC заданный RndC (если GenRndC == 0x00)
     * @return показатель отсутствия релейной атаки
     */
    public boolean proximityCheck(int pcKeyNr, byte[] rndC) {
        // 0x00: RndC задается в команде; 0x01: сгенерировать RndC
        byte genRndC = 0x00;
        // Сам поиск
        return this.proximityCheck(pcKeyNr, genRndC, ExoCollection.leadToLength(8, rndC));
    }

    /**
     * Поиск релейной атаки.
     * @author Namespace Stedd
     * @param pcKeyNr адрес ключа Flash Proximity Check MAC Key (LSB) во flash-памяти считывателя
     * @param genRndC 0x00: RndC задается в команде; 0x01: сгенерировать RndC
     * @param rndC заданный RndC (если GenRndC == 0x00)
     * @return показатель отсутствия релейной атаки
     */
    private boolean proximityCheck(int pcKeyNr, byte genRndC, byte... rndC) {
        // Steps[1] - количество циклов Proximity Check - должно быть 0x01
        byte steps = 0x01;
        // Сам поиск
        return this.applied(MifarePlusEV1ProximityCheck, ExoCollection.mergeArrays(
                new byte[] { steps },
                ExoNumber.toByteArray((short) pcKeyNr),
                new byte[] { genRndC },
                rndC
        ));
    }

}
